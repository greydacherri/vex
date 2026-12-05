// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Keycove} from "../src/Keycove.sol";
import {KeycoveFactory} from "../src/KeycoveFactory.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {NoReturnERC20} from "./mocks/NoReturnERC20.sol";

/// @notice Receiver that re-enters `execute` once from its `receive` hook and records the outcome.
contract Reenterer {
    Keycove public vault;
    uint8 public kind;
    bytes public params;
    bytes public sig;
    bool public attempted;
    bool public reentrySucceeded;
    bytes public reentryError;

    function arm(Keycove v, uint8 k, bytes calldata p, bytes calldata s) external {
        vault = v;
        kind = k;
        params = p;
        sig = s;
    }

    receive() external payable {
        if (attempted) return;
        attempted = true;
        try vault.execute(kind, params, sig) {
            reentrySucceeded = true;
        } catch (bytes memory e) {
            reentryError = e;
        }
    }
}

contract RejectingReceiver {
    receive() external payable {
        revert("no");
    }
}

contract KeycoveTest is Test {
    uint256 constant CHAIN = 46630;
    bytes32 constant SEED = keccak256("keycove test seed");
    bytes32 constant SEED2 = keccak256("keycove test seed 2");

    uint8 constant TRANSFER_ETH = 0;
    uint8 constant TRANSFER_ERC20 = 1;
    uint8 constant ROTATE_KEY = 2;
    uint8 constant MIGRATE = 3;

    event VaultCreated(address indexed vault, bytes32 pubSeed, bytes32 root);
    event Executed(uint256 indexed nonce, uint8 kind, uint256 leaf);
    event KeyRotated(bytes32 pubSeed, bytes32 root);
    event Migrated(address newVault);

    WotsMerkleVerifier verifier;
    KeycoveFactory factory;
    SparseWotsTree tree;
    Keycove vault;

    address alice = address(0xA11CE);

    function setUp() public {
        vm.chainId(CHAIN);
        verifier = new WotsMerkleVerifier();
        factory = new KeycoveFactory(verifier);
        uint32[] memory leaves = new uint32[](5);
        (leaves[0], leaves[1], leaves[2], leaves[3], leaves[4]) = (0, 1, 2, 3, 1023);
        tree = new SparseWotsTree(SEED, leaves);
        vault = Keycove(payable(factory.create(tree.pubSeed(), tree.root())));
        vm.deal(address(vault), 10 ether);
    }

    // ---------------------------------------------------------------- helpers

    function _ethParams(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encode(to, amount);
    }

    /// @dev Spec digest, computed independently of the vault.
    function _specDigest(address v, uint256 n, uint8 kind, bytes memory params) internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("KEYCOVE_ACTION_V1"), block.chainid, v, n, kind, keccak256(params)));
    }

    function _sign(SparseWotsTree t, Keycove v, uint32 leaf, uint8 kind, bytes memory params)
        internal
        view
        returns (bytes memory)
    {
        return t.signLeaf(leaf, v.digest(kind, params));
    }

    function _exec(SparseWotsTree t, Keycove v, uint32 leaf, uint8 kind, bytes memory params) internal {
        v.execute(kind, params, _sign(t, v, leaf, kind, params));
    }

    // ---------------------------------------------------------------- factory

    function test_factoryCreatesAtPredictedAddress() public {
        bytes32 ps = keccak256("ps");
        bytes32 rt = keccak256("rt");
        address predicted = factory.predict(ps, rt);
        assertEq(predicted.code.length, 0);
        vm.expectEmit(true, false, false, true, address(factory));
        emit VaultCreated(predicted, ps, rt);
        address created = factory.create(ps, rt);
        assertEq(created, predicted);
        Keycove v = Keycove(payable(created));
        assertEq(address(v.verifier()), address(verifier));
        assertEq(v.pubSeed(), ps);
        assertEq(v.root(), rt);
        assertEq(v.nonce(), 0);
        assertEq(v.epoch(), 0);
        assertEq(address(factory.verifier()), address(verifier));
    }

    /// @dev The CREATE2 salt binds the chain id, so one key never maps to the same vault address on
    /// two chains even when the factory has the same address there.
    function test_factorySaltBindsChainId() public {
        bytes32 ps = keccak256("ps");
        bytes32 rt = keccak256("rt");
        address onThisChain = factory.predict(ps, rt);
        bytes32 salt = keccak256(abi.encode(block.chainid, ps, rt));
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(type(Keycove).creationCode, abi.encode(address(verifier), ps, rt)));
        assertEq(onThisChain, vm.computeCreate2Address(salt, initCodeHash, address(factory)));
        vm.chainId(84532);
        address onOtherChain = factory.predict(ps, rt);
        assertTrue(onOtherChain != onThisChain, "same vault address on two chains");
        assertEq(factory.create(ps, rt), onOtherChain);
    }

    function test_factoryRejectsDuplicate() public {
        bytes32 ps = keccak256("ps");
        bytes32 rt = keccak256("rt");
        address first = factory.create(ps, rt);
        vm.expectRevert(abi.encodeWithSelector(KeycoveFactory.VaultExists.selector, first));
        factory.create(ps, rt);
    }

    // ---------------------------------------------------------------- digest

    function test_digestMatchesSpec() public view {
        bytes memory p = _ethParams(alice, 1 ether);
        assertEq(vault.digest(TRANSFER_ETH, p), _specDigest(address(vault), 0, TRANSFER_ETH, p));
    }

    // ---------------------------------------------------------------- transfers

    function test_transferETH() public {
        assertEq(vault.nonce(), 0);
        assertFalse(vault.isLeafUsed(0));
        bytes memory p = _ethParams(alice, 1.5 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p);
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, TRANSFER_ETH, 0);
        vault.execute(TRANSFER_ETH, p, sig);
        assertEq(alice.balance, 1.5 ether);
        assertEq(address(vault).balance, 8.5 ether);
        assertEq(vault.nonce(), 1);
        assertTrue(vault.isLeafUsed(0));
        assertFalse(vault.isLeafUsed(1));
    }

    function test_transferERC20() public {
        MockERC20 token = new MockERC20();
        token.mint(address(vault), 100e18);
        _exec(tree, vault, 0, TRANSFER_ERC20, abi.encode(address(token), alice, 40e18));
        assertEq(token.balanceOf(alice), 40e18);
        assertEq(token.balanceOf(address(vault)), 60e18);
        assertEq(vault.nonce(), 1);
        assertTrue(vault.isLeafUsed(0));
    }

    function test_transferTokenWithoutReturnValue() public {
        NoReturnERC20 token = new NoReturnERC20();
        token.mint(address(vault), 100e18);
        _exec(tree, vault, 0, TRANSFER_ERC20, abi.encode(address(token), alice, 25e18));
        assertEq(token.balanceOf(alice), 25e18);
        assertEq(token.balanceOf(address(vault)), 75e18);
    }

    function test_transferERC20ToNonContractReverts() public {
        bytes memory p = abi.encode(address(0xBEEF), alice, 1);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ERC20, p);
        vm.expectRevert(Keycove.TransferFailed.selector);
        vault.execute(TRANSFER_ERC20, p, sig);
    }

    function test_transferERC20InsufficientReverts() public {
        MockERC20 token = new MockERC20();
        bytes memory p = abi.encode(address(token), alice, 1);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ERC20, p);
        vm.expectRevert(Keycove.TransferFailed.selector);
        vault.execute(TRANSFER_ERC20, p, sig);
        assertFalse(vault.isLeafUsed(0));
        assertEq(vault.nonce(), 0);
    }

    function test_transferMoreThanBalanceReverts() public {
        bytes memory p = _ethParams(alice, 11 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p);
        vm.expectRevert(Keycove.TransferFailed.selector);
        vault.execute(TRANSFER_ETH, p, sig);
        // The whole call reverted: nothing consumed.
        assertEq(vault.nonce(), 0);
        assertFalse(vault.isLeafUsed(0));
        assertEq(address(vault).balance, 10 ether);
    }

    function test_transferToRejectingReceiverReverts() public {
        RejectingReceiver r = new RejectingReceiver();
        bytes memory p = _ethParams(address(r), 1 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p);
        vm.expectRevert(Keycove.TransferFailed.selector);
        vault.execute(TRANSFER_ETH, p, sig);
    }

    function test_unknownKindReverts() public {
        bytes memory p = _ethParams(alice, 1 ether);
        bytes memory sig = _sign(tree, vault, 0, 4, p);
        vm.expectRevert(abi.encodeWithSelector(Keycove.UnknownKind.selector, uint8(4)));
        vault.execute(4, p, sig);
    }

    function test_receivesETH() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(vault).balance, 11 ether);
    }

    // ---------------------------------------------------------------- signatures and replay

    function test_rejectsInvalidSignature() public {
        bytes memory p = _ethParams(alice, 1 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p);

        // Flip one bit in a chain value.
        bytes memory bad = bytes.concat(sig);
        bad[100] = bytes1(uint8(bad[100]) ^ 1);
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p, bad);

        // Signature over different params.
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, _ethParams(alice, 2 ether), sig);

        // Same params, different kind.
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ERC20, p, sig);

        // Malformed lengths.
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p, "");

        // Signature by another seed for the right digest.
        uint32[] memory leaves = new uint32[](1);
        SparseWotsTree other = new SparseWotsTree(SEED2, leaves);
        bytes memory foreign = _sign(other, vault, 0, TRANSFER_ETH, p);
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p, foreign);

        assertEq(vault.nonce(), 0);
        assertFalse(vault.isLeafUsed(0));
        assertEq(address(vault).balance, 10 ether);

        // The genuine signature still works afterwards.
        vault.execute(TRANSFER_ETH, p, sig);
        assertEq(alice.balance, 1 ether);
    }

    function test_rejectsLeafReuse() public {
        _exec(tree, vault, 0, TRANSFER_ETH, _ethParams(alice, 1 ether));
        bytes memory p = _ethParams(alice, 2 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p); // valid for nonce 1, but leaf 0 is spent
        vm.expectRevert(abi.encodeWithSelector(Keycove.LeafUsed.selector, uint256(0)));
        vault.execute(TRANSFER_ETH, p, sig);
    }

    function test_rejectsReplayOtherChain() public {
        bytes memory p = _ethParams(alice, 1 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p);
        vm.chainId(84532);
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p, sig);
    }

    function test_rejectsReplayOtherVault() public {
        // A second vault with the same key (deployed directly; the factory would refuse the duplicate).
        Keycove twin = new Keycove(verifier, tree.pubSeed(), tree.root());
        vm.deal(address(twin), 10 ether);
        bytes memory p = _ethParams(alice, 1 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p);
        vm.expectRevert(Keycove.InvalidSignature.selector);
        twin.execute(TRANSFER_ETH, p, sig);
        vault.execute(TRANSFER_ETH, p, sig);
        assertEq(alice.balance, 1 ether);
    }

    function test_rejectsReplayStaleNonce() public {
        // Signed at nonce 0 with leaf 1, but nonce 0 is consumed by another action first.
        bytes memory p = _ethParams(alice, 1 ether);
        bytes memory stale = _sign(tree, vault, 1, TRANSFER_ETH, p);
        _exec(tree, vault, 0, TRANSFER_ETH, _ethParams(alice, 2 ether));
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p, stale);

        // Replaying the exact executed call fails too.
        bytes memory p2 = _ethParams(alice, 3 ether);
        bytes memory sig2 = _sign(tree, vault, 2, TRANSFER_ETH, p2);
        vault.execute(TRANSFER_ETH, p2, sig2);
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p2, sig2);
        assertEq(alice.balance, 5 ether);
    }

    function test_sequenceOfLeaves() public {
        _exec(tree, vault, 0, TRANSFER_ETH, _ethParams(alice, 1 ether));
        _exec(tree, vault, 2, TRANSFER_ETH, _ethParams(alice, 1 ether)); // leaves need not be in order
        _exec(tree, vault, 1, TRANSFER_ETH, _ethParams(alice, 1 ether));
        assertEq(vault.nonce(), 3);
        assertTrue(vault.isLeafUsed(0) && vault.isLeafUsed(1) && vault.isLeafUsed(2));
        assertFalse(vault.isLeafUsed(3));
        assertEq(alice.balance, 3 ether);
    }

    function test_isLeafUsedOutOfRange() public view {
        assertFalse(vault.isLeafUsed(1024));
        assertFalse(vault.isLeafUsed(type(uint256).max));
    }

    // ---------------------------------------------------------------- rotation

    function test_lastLeafOnlyRotates() public {
        _exec(tree, vault, 0, TRANSFER_ETH, _ethParams(alice, 1 ether));
        assertTrue(vault.isLeafUsed(0));

        bytes memory p = _ethParams(alice, 1 ether);
        bytes memory sig = _sign(tree, vault, 1023, TRANSFER_ETH, p);
        vm.expectRevert(Keycove.LastLeafOnlyRotates.selector);
        vault.execute(TRANSFER_ETH, p, sig);

        uint32[] memory leaves = new uint32[](1);
        SparseWotsTree next = new SparseWotsTree(SEED2, leaves);
        bytes memory rp = abi.encode(next.pubSeed(), next.root());
        bytes memory rsig = _sign(tree, vault, 1023, ROTATE_KEY, rp);
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(1, ROTATE_KEY, 1023);
        vm.expectEmit(false, false, false, true, address(vault));
        emit KeyRotated(next.pubSeed(), next.root());
        vault.execute(ROTATE_KEY, rp, rsig);

        assertEq(vault.pubSeed(), next.pubSeed());
        assertEq(vault.root(), next.root());
        assertEq(vault.epoch(), 1);
        assertEq(vault.nonce(), 2);
        assertFalse(vault.isLeafUsed(0));
        assertFalse(vault.isLeafUsed(1023));
    }

    function test_rotateFromAnyLeafThenNewKeyOnly() public {
        uint32[] memory leaves = new uint32[](1);
        SparseWotsTree next = new SparseWotsTree(SEED2, leaves);
        _exec(tree, vault, 3, ROTATE_KEY, abi.encode(next.pubSeed(), next.root()));
        assertEq(vault.epoch(), 1);

        // Old key no longer accepted, even on an unused leaf.
        bytes memory p = _ethParams(alice, 1 ether);
        bytes memory oldSig = _sign(tree, vault, 0, TRANSFER_ETH, p);
        vm.expectRevert(Keycove.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p, oldSig);

        // New key's leaf 0 works and is tracked in the new epoch.
        _exec(next, vault, 0, TRANSFER_ETH, p);
        assertEq(alice.balance, 1 ether);
        assertTrue(vault.isLeafUsed(0));
        bytes memory again = _sign(next, vault, 0, TRANSFER_ETH, p);
        vm.expectRevert(abi.encodeWithSelector(Keycove.LeafUsed.selector, uint256(0)));
        vault.execute(TRANSFER_ETH, p, again);
    }

    function _keyId(SparseWotsTree t) internal view returns (bytes32) {
        return keccak256(abi.encode(t.pubSeed(), t.root()));
    }

    function test_rotateToSameKeyReverts() public {
        assertTrue(vault.usedKey(_keyId(tree)));
        bytes memory rp = abi.encode(tree.pubSeed(), tree.root());
        bytes memory rsig = _sign(tree, vault, 3, ROTATE_KEY, rp);
        vm.expectRevert(Keycove.KeyAlreadyUsed.selector);
        vault.execute(ROTATE_KEY, rp, rsig);
        // Rejected rotation consumed nothing.
        assertEq(vault.nonce(), 0);
        assertEq(vault.epoch(), 0);
        assertFalse(vault.isLeafUsed(3));
        assertEq(vault.root(), tree.root());
    }

    function test_rotateBackToEarlierKeyReverts() public {
        // A -> B succeeds.
        uint32[] memory leaves = new uint32[](1);
        SparseWotsTree b = new SparseWotsTree(SEED2, leaves);
        _exec(tree, vault, 3, ROTATE_KEY, abi.encode(b.pubSeed(), b.root()));
        assertTrue(vault.usedKey(_keyId(tree)));
        assertTrue(vault.usedKey(_keyId(b)));
        assertEq(vault.epoch(), 1);

        // B -> A is refused: it would re-activate A's already-revealed leaves (leaf 3 signed above).
        bytes memory rp = abi.encode(tree.pubSeed(), tree.root());
        bytes memory rsig = _sign(b, vault, 0, ROTATE_KEY, rp);
        vm.expectRevert(Keycove.KeyAlreadyUsed.selector);
        vault.execute(ROTATE_KEY, rp, rsig);
        assertEq(vault.nonce(), 1);
        assertEq(vault.epoch(), 1);
        assertFalse(vault.isLeafUsed(0));
        assertEq(vault.root(), b.root());

        // Rotating to the current key B is refused as well.
        bytes memory same = abi.encode(b.pubSeed(), b.root());
        bytes memory ssig = _sign(b, vault, 0, ROTATE_KEY, same);
        vm.expectRevert(Keycove.KeyAlreadyUsed.selector);
        vault.execute(ROTATE_KEY, same, ssig);
    }

    // ---------------------------------------------------------------- migration

    function test_migrateMovesEverything() public {
        MockERC20 a = new MockERC20();
        NoReturnERC20 b = new NoReturnERC20();
        a.mint(address(vault), 7e18);
        b.mint(address(vault), 9e18);
        address newVault = factory.create(keccak256("new ps"), keccak256("new root"));

        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (address(a), address(b));
        bytes memory p = abi.encode(newVault, tokens);
        bytes memory sig = _sign(tree, vault, 0, MIGRATE, p);
        vm.expectEmit(false, false, false, true, address(vault));
        emit Migrated(newVault);
        vault.execute(MIGRATE, p, sig);

        assertEq(newVault.balance, 10 ether);
        assertEq(address(vault).balance, 0);
        assertEq(a.balanceOf(newVault), 7e18);
        assertEq(b.balanceOf(newVault), 9e18);
        assertEq(a.balanceOf(address(vault)), 0);
        assertEq(b.balanceOf(address(vault)), 0);
        assertEq(vault.nonce(), 1);
    }

    function test_migrateNonContractTokenReverts() public {
        address[] memory tokens = new address[](1);
        tokens[0] = address(0xBEEF);
        bytes memory p = abi.encode(address(0x1234), tokens);
        bytes memory sig = _sign(tree, vault, 0, MIGRATE, p);
        vm.expectRevert(Keycove.TransferFailed.selector);
        vault.execute(MIGRATE, p, sig);
    }

    // ---------------------------------------------------------------- reentrancy

    function test_reentrancyCannotReplay() public {
        Reenterer r = new Reenterer();
        bytes memory p = _ethParams(address(r), 1 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p);
        r.arm(vault, TRANSFER_ETH, p, sig); // re-enter with the very same signature
        vault.execute(TRANSFER_ETH, p, sig);

        assertTrue(r.attempted());
        assertFalse(r.reentrySucceeded());
        // Nonce was already bumped when the receiver ran, so the replayed digest no longer matches.
        assertEq(r.reentryError(), abi.encodeWithSelector(Keycove.InvalidSignature.selector));
        assertEq(address(r).balance, 1 ether);
        assertEq(address(vault).balance, 9 ether);
        assertEq(vault.nonce(), 1);
    }

    function test_reentrancyCannotReuseLeaf() public {
        // A signature for the *next* nonce with the same leaf: valid digest, but the leaf was
        // marked used before the external call.
        Reenterer r = new Reenterer();
        bytes memory p = _ethParams(address(r), 1 ether);
        bytes memory sig = _sign(tree, vault, 0, TRANSFER_ETH, p);
        bytes memory next = tree.signLeaf(0, _specDigest(address(vault), 1, TRANSFER_ETH, p));
        r.arm(vault, TRANSFER_ETH, p, next);
        vault.execute(TRANSFER_ETH, p, sig);

        assertFalse(r.reentrySucceeded());
        assertEq(r.reentryError(), abi.encodeWithSelector(Keycove.LeafUsed.selector, uint256(0)));
        assertEq(address(vault).balance, 9 ether);
    }

    // ---------------------------------------------------------------- JS interop vectors
    function _vecEntry(string memory obj, uint8 kind, bytes memory params, bytes memory sig)
        internal
        returns (string memory)
    {
        vm.serializeUint(obj, "kind", kind);
        vm.serializeBytes(obj, "params", params);
        vm.serializeBytes32(obj, "digest", vault.digest(kind, params));
        return vm.serializeBytes(obj, "calldata", abi.encodeCall(Keycove.execute, (kind, params, sig)));
    }

    /// @notice Writes digest/calldata vectors consumed by chain/app/test/abi.test.mjs.
    function test_exportDigestVector() public {
        bytes32[67] memory chains;
        for (uint256 i = 0; i < 67; i++) chains[i] = bytes32(i + 1);
        bytes32[10] memory path;
        for (uint256 j = 0; j < 10; j++) path[j] = bytes32(100 + j);
        bytes memory sig = abi.encode(uint32(5), chains, path);
        assertEq(sig.length, 2496);

        address[] memory tokens = new address[](2);
        tokens[0] = address(0x1111111111111111111111111111111111111111);
        tokens[1] = address(0x2222222222222222222222222222222222222222);

        string memory k0 = _vecEntry("k0", 0, abi.encode(alice, uint256(1 ether)), sig);
        string memory k1 = _vecEntry(
            "k1", 1, abi.encode(address(0x3333333333333333333333333333333333333333), alice, uint256(12345)), sig
        );
        string memory k2 = _vecEntry("k2", 2, abi.encode(keccak256("new pubSeed"), keccak256("new root")), sig);
        string memory k3 =
            _vecEntry("k3", 3, abi.encode(address(0x4444444444444444444444444444444444444444), tokens), sig);

        string memory root = "digestVector";
        vm.serializeUint(root, "chainId", block.chainid);
        vm.serializeAddress(root, "vault", address(vault));
        vm.serializeUint(root, "nonce", vault.nonce());
        vm.serializeBytes(root, "sig", sig);
        vm.serializeString(root, "kind0", k0);
        vm.serializeString(root, "kind1", k1);
        vm.serializeString(root, "kind2", k2);
        string memory out = vm.serializeString(root, "kind3", k3);
        vm.writeJson(out, "./test/vectors/digest.json");
    }

    /// @notice Writes the CREATE2 vector consumed by chain/app/test/create2.test.mjs: the app computes
    /// vault addresses locally from Keycove's creation code (pinned in app/lib/create2-params.js,
    /// rendered from this file by scripts/render-proof.mjs) and must match the factory's `predict`.
    function test_exportCreate2Vector() public {
        bytes32 ps = keccak256("create2 vector pubSeed");
        bytes32 rt = keccak256("create2 vector root");
        string memory root = "create2Vector";
        vm.serializeUint(root, "chainId", block.chainid);
        vm.serializeAddress(root, "factory", address(factory));
        vm.serializeAddress(root, "verifier", address(verifier));
        vm.serializeBytes32(root, "pubSeed", ps);
        vm.serializeBytes32(root, "root", rt);
        vm.serializeAddress(root, "vault", factory.predict(ps, rt));
        vm.serializeBytes32(root, "creationCodeHash", keccak256(type(Keycove).creationCode));
        string memory out = vm.serializeBytes(root, "creationCode", type(Keycove).creationCode);
        vm.writeJson(out, "./test/vectors/create2.json");
    }
}
