// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Keycove} from "../src/Keycove.sol";
import {KeycoveFactory} from "../src/KeycoveFactory.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {WotsSigner} from "./utils/WotsSigner.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MockERC20} from "./mocks/MockERC20.sol";

/// @notice Drives `execute` with random kinds and params and signatures the vault must reject:
/// genuine WOTS signatures from a wrong seed over the right digest, random well-shaped blobs,
/// random-length junk, and a replay of the one signature that was legitimately used in setUp.
contract VaultHandler is Test {
    Keycove public immutable vault;
    MockERC20 public immutable token;
    WotsSigner public immutable signer;
    bytes32 public constant WRONG_SEED = keccak256("attacker seed");

    bytes public replayParams;
    bytes public replaySig;

    uint256 public ghostDeposits;
    uint256 public calls;
    uint256 public successes;

    constructor(Keycove v, MockERC20 t, bytes memory rp, bytes memory rs) {
        vault = v;
        token = t;
        signer = new WotsSigner();
        replayParams = rp;
        replaySig = rs;
    }

    function deposit(uint96 amount) external {
        vm.deal(address(this), amount);
        (bool ok,) = address(vault).call{value: amount}("");
        require(ok);
        ghostDeposits += amount;
    }

    function _params(uint8 kind, address to, uint256 amount) internal view returns (bytes memory) {
        if (kind == 0) return abi.encode(to, amount);
        if (kind == 1) return abi.encode(address(token), to, amount);
        if (kind == 2) return abi.encode(bytes32(amount), keccak256(abi.encode(to)));
        address[] memory tokens = new address[](1);
        tokens[0] = address(token);
        return abi.encode(to, tokens);
    }

    function attack(uint8 kindSeed, address to, uint256 amount, uint8 mode, bytes32 junk, uint16 len) external {
        calls++;
        uint8 kind = uint8(kindSeed % 5); // includes one unknown kind
        bytes memory params = _params(kind, to, amount);
        bytes memory sig;
        mode = mode % 4;
        if (mode == 0) {
            // Genuine WOTS-Merkle signature of the correct digest, but from a different key.
            (,, sig) = signer.signSynthetic(WRONG_SEED, uint32(uint256(junk) % 1024), vault.digest(kind, params));
        } else if (mode == 1) {
            // Correctly shaped (2496 bytes) but random content.
            bytes32[67] memory chains;
            bytes32[10] memory path;
            for (uint256 i = 0; i < 67; i++) chains[i] = keccak256(abi.encode(junk, i));
            for (uint256 i = 0; i < 10; i++) path[i] = keccak256(abi.encode(junk, "p", i));
            sig = abi.encode(uint32(uint256(junk) % 1024), chains, path);
        } else if (mode == 2) {
            // Random length junk.
            sig = new bytes(len % 3000);
            for (uint256 i = 0; i < sig.length; i += 32) {
                bytes32 w = keccak256(abi.encode(junk, i));
                assembly ("memory-safe") {
                    mstore(add(add(sig, 32), i), w)
                }
            }
        } else {
            // Replay of the signature that was legitimately executed in setUp.
            kind = 0;
            params = replayParams;
            sig = replaySig;
        }
        try vault.execute(kind, params, sig) {
            successes++;
        } catch {}
    }

    receive() external payable {}
}

contract KeycoveInvariantTest is Test {
    Keycove vault;
    MockERC20 token;
    VaultHandler handler;
    uint256 constant START = 10 ether;
    uint256 constant TOKENS = 1_000e18;

    function setUp() public {
        vm.chainId(46630);
        WotsMerkleVerifier verifier = new WotsMerkleVerifier();
        KeycoveFactory factory = new KeycoveFactory(verifier);
        uint32[] memory leaves = new uint32[](1);
        SparseWotsTree tree = new SparseWotsTree(keccak256("invariant owner seed"), leaves);
        vault = Keycove(payable(factory.create(tree.pubSeed(), tree.root())));
        token = new MockERC20();
        token.mint(address(vault), TOKENS);

        // One legitimate action (nonce 0, leaf 0) whose signature the handler will try to replay.
        vm.deal(address(vault), START + 1 ether);
        bytes memory p = abi.encode(address(0xA11CE), uint256(1 ether));
        bytes memory sig = tree.signLeaf(0, vault.digest(0, p));
        vault.execute(0, p, sig);
        assertEq(address(vault).balance, START);

        handler = new VaultHandler(vault, token, p, sig);
        targetContract(address(handler));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 50
    function invariant_fundsOnlyMoveWithValidSignature() public view {
        assertGe(address(vault).balance, START);
        assertEq(address(vault).balance, START + handler.ghostDeposits());
        assertEq(token.balanceOf(address(vault)), TOKENS);
        assertEq(vault.nonce(), 1);
        assertEq(vault.epoch(), 0);
        assertEq(handler.successes(), 0);
    }

    function afterInvariant() external view {
        // Make sure the fuzzer actually exercised the handler.
        assertGt(handler.calls(), 0);
    }
}
