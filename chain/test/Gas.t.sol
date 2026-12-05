// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {QVault} from "../src/QVault.sol";
import {QVaultFactory} from "../src/QVaultFactory.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MockERC20} from "./mocks/MockERC20.sol";

/// @notice Measures gas per action kind and factory create. Each action is its own test function, so each runs as
/// its own transaction with cold access lists (no warm state shared between kinds).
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
    QVault vault;
    address alice = address(0xA11CE);

    function setUp() public {
        vm.chainId(46630);
        factory = new QVaultFactory(new WotsMerkleVerifier());
        uint32[] memory leaves = new uint32[](1);
        tree = new SparseWotsTree(SEED, leaves);
        vault = QVault(payable(factory.create(tree.pubSeed(), tree.root())));
        vm.deal(address(vault), 10 ether);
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

    function _run(QVault v, SparseWotsTree t, string memory name, uint8 kind, bytes memory params) internal {
        bytes memory sig = t.signLeaf(0, v.digest(kind, params));
        bytes memory cd = abi.encodeCall(QVault.execute, (kind, params, sig));
        uint256 g = gasleft();
        v.execute(kind, params, sig);
        _record(name, g - gasleft(), cd);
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
        _run(vault, tree, "execute_TransferETH", 0, abi.encode(alice, 1 ether));
    }

    function test_gasTransferERC20() public {
        MockERC20 token = new MockERC20();
        token.mint(address(vault), 100e18);
        _run(vault, tree, "execute_TransferERC20", 1, abi.encode(address(token), alice, 1e18));
    }

    function test_gasRotateKey() public {
        uint32[] memory one = new uint32[](1);
        SparseWotsTree next = new SparseWotsTree(SEED2, one);
        _run(vault, tree, "execute_RotateKey", 2, abi.encode(next.pubSeed(), next.root()));
    }

    function test_gasMigrate() public {
        MockERC20 token = new MockERC20();
        token.mint(address(vault), 100e18);
        address newVault = factory.create(keccak256("new ps"), keccak256("new root"));
        address[] memory tokens = new address[](1);
        tokens[0] = address(token);
        _run(vault, tree, "execute_Migrate_ETH_and_1_token", 3, abi.encode(newVault, tokens));
    }
}
