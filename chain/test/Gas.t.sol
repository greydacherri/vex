// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {QVault} from "../src/QVault.sol";
import {QVaultFactory} from "../src/QVaultFactory.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";

/// @dev Accepts every signature as leaf 0. WOTS verification cost depends on the digest (chain
/// lengths), and the digest depends on the vault address and params, so comparing two action kinds
/// through the real verifier mixes in digest noise. This isolates the action-dependent cost.
contract AcceptAllVerifier is IPQVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool, uint256) {
        return (true, 0);
    }
}

/// @notice Measures gas per action kind and factory create. Each action is its own test function.
///
/// Cold state: everything that changes state (token mint, destination vault, key tree) is created in setUp, which
/// is committed before the test body runs, and the test body only reads (digest, signing) before the measured call.
/// test_callsFromTestStartCold proves that, in forge tests, an earlier call from the test body does not warm
/// accounts or slots for a later call, so the measured call pays cold access like the first call of a transaction.
/// (Warmth inside the measured call, for example the verifier called twice, is real and is included.)
///
/// For every action two figures are written to gas/actions/<name>.txt, one `name value` per line:
///   <name>_exec  gasleft() delta around the call: execution gas only. Excludes the 21,000 base cost and calldata.
///   <name>_tx    _exec + 21,000 + calldata gas (4 per zero byte, 16 per non-zero byte) of the actual call data.
///                An estimate of the full gas of a transaction sending that call; no access-list or refund effects.
/// The docs gas table is rendered from these files (scripts/render-proof.mjs).
contract GasTest is Test {
    bytes32 constant SEED = keccak256("qvault gas seed");
    bytes32 constant SEED2 = keccak256("qvault gas seed 2");

    QVaultFactory factory;
    SparseWotsTree tree;
    SparseWotsTree nextTree;
    QVault vault;
    MockERC20 token;
    address newVault;
    address alice = address(0xA11CE);
    QVault flatVault; // same QVault code, constant-cost verifier (see AcceptAllVerifier)

    function setUp() public {
        vm.chainId(46630);
        factory = new QVaultFactory(new WotsMerkleVerifier());
        uint32[] memory leaves = new uint32[](1);
        tree = new SparseWotsTree(SEED, leaves);
        nextTree = new SparseWotsTree(SEED2, leaves);
        vault = QVault(payable(factory.create(tree.pubSeed(), tree.root())));
        vm.deal(address(vault), 10 ether);
        token = new MockERC20();
        token.mint(address(vault), 100e18);
        newVault = factory.create(keccak256("new ps"), keccak256("new root"));
        flatVault = new QVault(new AcceptAllVerifier(), tree.pubSeed(), tree.root());
        vm.deal(address(flatVault), 10 ether);
        token.mint(address(flatVault), 100e18);
    }

    function _calldataGas(bytes memory data) internal pure returns (uint256 g) {
        for (uint256 i = 0; i < data.length; i++) {
            g += data[i] == 0 ? 4 : 16;
        }
    }

    function _record(string memory name, uint256 execGas, bytes memory callData) internal {
        string memory out = string.concat(
            name, "_exec ", vm.toString(execGas), "\n", name, "_tx ", vm.toString(execGas + 21000 + _calldataGas(callData)), "\n"
        );
        vm.writeFile(string.concat("./gas/actions/", name, ".txt"), out);
    }

    function _run(string memory name, uint8 kind, bytes memory params) internal returns (uint256 g) {
        bytes memory sig = tree.signLeaf(0, vault.digest(kind, params));
        bytes memory cd = abi.encodeCall(QVault.execute, (kind, params, sig));
        g = gasleft();
        vault.execute(kind, params, sig);
        g = g - gasleft();
        _record(name, g, cd);
    }

    /// @dev Sanity check on the method: two consecutive calls from the test body cost the same (within a few gas of measurement noise), and both include
    /// the cold account (2,600) and cold slot (2,100) access, so nothing is carried over from earlier calls.
    function test_callsFromTestStartCold() public view {
        uint256 g = gasleft();
        vault.nonce();
        uint256 first = g - gasleft();
        g = gasleft();
        vault.nonce();
        uint256 second = g - gasleft();
        assertApproxEqAbs(first, second, 50, "second call must not be cheaper (would mean warm state carried over)");
        assertGe(first, 2600 + 2100, "call must include cold account and cold slot access");
    }

    function test_gasFactoryCreate() public {
        bytes32 ps = keccak256("gas ps");
        bytes32 rt = keccak256("gas root");
        bytes memory cd = abi.encodeCall(QVaultFactory.create, (ps, rt));
        uint256 g = gasleft();
        factory.create(ps, rt);
        _record("factory_create", g - gasleft(), cd);
    }

    function test_gasTransferETH() public {
        _run("execute_TransferETH", 0, abi.encode(alice, 1 ether));
    }

    function test_gasTransferERC20() public {
        _run("execute_TransferERC20", 1, abi.encode(address(token), alice, 1e18));
    }

    function test_gasRotateKey() public {
        _run("execute_RotateKey", 2, abi.encode(nextTree.pubSeed(), nextTree.root()));
    }

    function test_gasMigrate() public {
        address[] memory tokens = new address[](1);
        tokens[0] = address(token);
        _run("execute_Migrate_ETH_and_1_token", 3, abi.encode(newVault, tokens));
    }

    /// @dev Both transfer kinds start cold; the token path touches a second contract, so it must cost more.
    /// Measured on flatVault so the digest-dependent WOTS cost does not enter the comparison, and with
    /// an existing recipient account: an ETH send to a never-seen address pays the 25,000 new-account
    /// charge, which can outweigh the token path (the published per-action figures keep that case).
    function test_erc20CostsMoreThanEth() public {
        vm.deal(alice, 1);
        uint256 snap = vm.snapshotState();
        uint256 eth = _runFlat(0, abi.encode(alice, 1 ether));
        vm.revertToState(snap);
        uint256 erc = _runFlat(1, abi.encode(address(token), alice, 1e18));
        assertGt(erc, eth);
    }

    function _runFlat(uint8 kind, bytes memory params) internal returns (uint256 g) {
        bytes memory sig = new bytes(2496);
        g = gasleft();
        flatVault.execute(kind, params, sig);
        g = g - gasleft();
    }
}
