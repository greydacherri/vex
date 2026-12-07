// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {VexV2} from "../src/VexV2.sol";
import {IMlDsa65Verifier} from "../src/interfaces/IMlDsa65Verifier.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {NoReturnERC20} from "./mocks/NoReturnERC20.sol";
import {CallbackERC20} from "./mocks/CallbackERC20.sol";
import {MlDsaFixtures} from "./utils/MlDsaFixtures.sol";
import {GasMeter, TxGas} from "./utils/TxGas.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";

/// @notice Receiver that re-enters `execute` once from its `receive` hook and records the outcome.
contract ReentererV2 {
    VexV2 public vault;
    uint8 public kind;
    bytes public params;
    bytes public pk;
    bytes public sig;
    bool public attempted;
    bool public reentrySucceeded;
    bytes public reentryError;

    function arm(VexV2 v, uint8 k, bytes calldata p, bytes calldata key, bytes calldata s) external {
        vault = v;
        kind = k;
        params = p;
        pk = key;
        sig = s;
    }

    receive() external payable {
        if (attempted) return;
        attempted = true;
        try vault.execute(kind, params, pk, sig) {
            reentrySucceeded = true;
        } catch (bytes memory e) {
            reentryError = e;
        }
    }
}

contract RejectingReceiverV2 {
    receive() external payable {
        revert("no");
    }
}

/// @notice A daily key that is a contract: it pays itself, and from its ETH `receive` hook or its token callback
/// (CallbackERC20) re-enters dailySpend once, recording the outcome.
contract ReentrantDailyKey {
    VexV2 public vault;
    address public reToken;
    uint256 public reAmount;
    bool public attempted;
    bool public reentrySucceeded;
    bytes public reentryError;

    function arm(VexV2 v, address token, uint256 amount) external {
        vault = v;
        reToken = token;
        reAmount = amount;
    }

    function spend(address token, uint256 amount) external {
        vault.dailySpend(token, address(this), amount);
    }

    function _reenter() internal {
        if (attempted) return;
        attempted = true;
        try vault.dailySpend(reToken, address(this), reAmount) {
            reentrySucceeded = true;
        } catch (bytes memory e) {
            reentryError = e;
        }
    }

    receive() external payable {
        _reenter();
    }

    function onTokenReceived(address, uint256) external {
        _reenter();
    }
}

/// @notice An agent that is a contract: it pays itself, and from its ETH `receive` hook or its token callback
/// (CallbackERC20) re-enters agentSpend once, recording the outcome.
contract ReentrantAgent {
    VexV2 public vault;
    address public reToken;
    uint256 public reAmount;
    bool public attempted;
    bool public reentrySucceeded;
    bytes public reentryError;

    function arm(VexV2 v, address token, uint256 amount) external {
        vault = v;
        reToken = token;
        reAmount = amount;
    }

    function spend(address token, uint256 amount) external {
        vault.agentSpend(token, address(this), amount);
    }

    function _reenter() internal {
        if (attempted) return;
        attempted = true;
        try vault.agentSpend(reToken, address(this), reAmount) {
            reentrySucceeded = true;
        } catch (bytes memory e) {
            reentryError = e;
        }
    }

    receive() external payable {
        _reenter();
    }

    function onTokenReceived(address, uint256) external {
        _reenter();
    }
}

/// @notice VexV2: main-key path (kinds 0-11), recovery key, guardians, the 48-hour delay, the sentinel freeze, the
/// daily key and agent keys.
///
/// Signatures come from test/vectors/v2-fixtures.json (scripts/make-v2-fixtures.mjs), signed in JS for a vault at
/// FIX_VAULT on chain FIX_CHAIN_ID. The vault is placed there with deployCodeTo and every contract a fixture's params
/// name (tokens, receivers) is placed at its fixed address with vm.etch. Before a fixture signature is used, `_case`
/// asserts that the Solidity-built params equal the fixture's params and that vault.digest(...) equals the fixture
/// digest, so any drift between the contract, this test and the generator fails loudly.
///
/// The recovery key is the sparse WOTS+ Merkle tree "rec0" of the fixture file (SparseWotsTree; leaves 0-3 and 1023
/// can sign), whose key the generator recomputed; recovery signatures are made here over the recovery digest computed
/// from the formula (_specRecoveryDigest), after asserting vault.recoveryDigest(h) equals it.
contract VexV2Test is Test, MlDsaFixtures, TxGas {
    uint8 constant TRANSFER_ETH = 0;
    uint8 constant TRANSFER_ERC20 = 1;
    uint8 constant ROTATE_MAIN = 2;
    uint8 constant MIGRATE = 3;
    uint8 constant SET_RECOVERY = 4;
    uint8 constant SET_GUARDIANS = 5;
    uint8 constant CANCEL_RECOVERY = 6;
    uint8 constant SET_DAILY_KEY = 7;
    uint8 constant SET_AGENT = 8;
    uint8 constant REVOKE_AGENT = 9;
    uint8 constant SET_SENTINEL = 10;
    uint8 constant UNFREEZE = 11;
    uint64 constant DELAY = 48 hours;
    uint8 constant SOURCE_RECOVERY_KEY = 1;
    uint8 constant SOURCE_GUARDIANS = 2;
    uint256 constant WOTS_SIG_BYTES = 2496;
    uint256 constant T0 = 1_700_000_000;

    uint256 constant SIG_BYTES = 3309;

    bytes32 constant REC_SEED = keccak256("vex v2 test recovery pubSeed");
    bytes32 constant REC_ROOT = keccak256("vex v2 test recovery root");
    address constant G1 = FIX_G1;
    address constant G2 = FIX_G2;
    address constant G3 = FIX_G3;
    address constant G4 = FIX_G4;
    address constant TWIN = 0x7100000000000000000000000000000000000007;

    event Executed(uint256 indexed nonce, uint8 kind);
    event MainKeyRotated(bytes32 newMainKeyHash);
    event Migrated(address newVault);
    event RecoveryProposed(bytes32 newMainKeyHash, uint64 eta, uint8 source);
    event RecoveryCancelled(bytes32 newMainKeyHash);
    event RecoveryFinalized(bytes32 newMainKeyHash);
    event GuardianApproved(address guardian, bytes32 newMainKeyHash);
    event GuardiansSet(address[3] guardians);
    event RecoverySet(bytes32 pubSeed, bytes32 root);
    event SentinelSet(address sentinel);
    event VaultFrozen(address by);
    event Unfrozen();
    event DailyKeySet(address key);
    event DailySpent(address indexed key, address token, address to, uint256 amount);
    event AgentSet(address agent, address token, uint256 dailyLimit, uint64 expiry);
    event AgentRevoked(address agent);
    event AgentSpent(address indexed agent, address token, address to, uint256 amount);

    MlDsa65Verifier ml;
    WotsMerkleVerifier wots;
    GasMeter meter;
    VexV2 vault;

    bytes pkMain;
    bytes32 hMain;
    bytes pkNext;
    bytes32 hNext;
    bytes pkUnreg;
    bytes32 hUnreg;
    bytes pkThird;
    bytes32 hThird;

    SparseWotsTree rec0; // the vault's recovery key
    bytes32 recSeed;
    bytes32 recRoot;

    function setUp() public {
        vm.chainId(FIX_CHAIN_ID);
        string memory j = _fixtures();
        assertEq(vm.parseJsonUint(j, ".chainId"), FIX_CHAIN_ID, "fixture chain id");
        assertEq(vm.parseJsonAddress(j, ".vault"), FIX_VAULT, "fixture vault address");

        ml = new MlDsa65Verifier();
        wots = new WotsMerkleVerifier();
        meter = new GasMeter();
        (pkMain, hMain) = _fixtureKey("main");
        (pkNext, hNext) = _fixtureKey("next");
        (pkUnreg, hUnreg) = _fixtureKey("unregistered");
        (pkThird, hThird) = _fixtureKey("third");
        assertEq(ml.register(pkMain), hMain);
        assertEq(ml.register(pkNext), hNext);
        assertEq(ml.register(pkThird), hThird);
        assertFalse(ml.isRegistered(hUnreg));

        rec0 = _recoveryTree("rec0");
        (recSeed, recRoot) = rec0.key();

        vm.warp(T0);
        vault = _deploy(FIX_VAULT, hMain, _guardians(G1, G2, G3));
        vm.deal(address(vault), 10 ether);

        vm.etch(FIX_TOKEN, address(new MockERC20()).code);
        vm.etch(FIX_NR_TOKEN, address(new NoReturnERC20()).code);
        vm.etch(FIX_REENTER, address(new ReentererV2()).code);
        vm.etch(FIX_REJECT, address(new RejectingReceiverV2()).code);
        vm.etch(FIX_CB_TOKEN, address(new CallbackERC20()).code);
        vm.etch(FIX_DAILY_REENTER, address(new ReentrantDailyKey()).code);
        vm.etch(FIX_AGENT_REENTER, address(new ReentrantAgent()).code);
    }

    // ---------------------------------------------------------------- helpers

    function _guardians(address a, address b, address c) internal pure returns (address[3] memory g) {
        (g[0], g[1], g[2]) = (a, b, c);
    }

    function _args(bytes32 mainHash, address[3] memory g) internal view returns (bytes memory) {
        return abi.encode(address(ml), address(wots), mainHash, recSeed, recRoot, g);
    }

    function _deploy(address target, bytes32 mainHash, address[3] memory g) internal returns (VexV2) {
        deployCodeTo("VexV2.sol:VexV2", _args(mainHash, g), target);
        return VexV2(payable(target));
    }

    function _pk(string memory key) internal view returns (bytes memory) {
        bytes32 k = keccak256(bytes(key));
        if (k == keccak256("main")) return pkMain;
        if (k == keccak256("next")) return pkNext;
        if (k == keccak256("unregistered")) return pkUnreg;
        if (k == keccak256("third")) return pkThird;
        revert("unknown fixture key");
    }

    /// @dev Spec digest, computed independently of the vault.
    function _specDigest(address v, uint256 n, uint8 kind, bytes memory params) internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("VEX_V2_ACTION"), block.chainid, v, n, kind, keccak256(params)));
    }

    /// @dev Loads fixture `name` and checks it against what this test builds and what the vault would sign now.
    function _case(string memory name, uint8 kind, bytes memory params) internal returns (FixtureCase memory c) {
        c = _caseAt(name, kind, params, vault.nonce());
    }

    /// @dev As _case, for a case signed at nonce `n`; the vault's digest is compared only when n is the current nonce.
    function _caseAt(string memory name, uint8 kind, bytes memory params, uint256 n)
        internal
        returns (FixtureCase memory c)
    {
        c = _fixtureCase(name);
        assertEq(c.kind, kind, string.concat(name, ": kind"));
        assertEq(c.params, params, string.concat(name, ": params"));
        assertEq(c.nonce, n, string.concat(name, ": nonce"));
        assertEq(c.digest, _specDigest(address(vault), c.nonce, kind, params), string.concat(name, ": spec digest"));
        if (n == vault.nonce()) assertEq(vault.digest(kind, params), c.digest, string.concat(name, ": vault digest"));
        assertEq(c.sig.length, SIG_BYTES, string.concat(name, ": sig length"));
    }

    /// @dev Builds the sparse recovery tree `name` of the fixture file and checks it has the generator's key.
    function _recoveryTree(string memory name) internal returns (SparseWotsTree t) {
        FixtureRecoveryKey memory r = _fixtureRecoveryKey(name);
        t = new SparseWotsTree(r.seed, r.realLeaves);
        assertEq(t.pubSeed(), r.pubSeed, string.concat(name, ": pubSeed"));
        assertEq(t.root(), r.root, string.concat(name, ": root"));
    }

    /// @dev Spec recovery digest, computed independently of the vault.
    function _specRecoveryDigest(address v, uint256 rn, bytes32 h) internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("VEX_V2_RECOVERY"), block.chainid, v, rn, h));
    }

    /// @dev Recovery signature by `t`'s `leaf` over the spec digest for `h` at the vault's current recovery nonce.
    function _recSig(SparseWotsTree t, uint32 leaf, bytes32 h) internal view returns (bytes memory) {
        bytes32 d = _specRecoveryDigest(address(vault), vault.recoveryNonce(), h);
        assertEq(vault.recoveryDigest(h), d, "vault recovery digest");
        return t.signLeaf(leaf, d);
    }

    function _propose(uint32 leaf, bytes32 h) internal {
        vault.proposeRecovery(h, _recSig(rec0, leaf, h));
    }

    function _pending() internal view returns (bytes32 h, uint64 eta, uint8 source) {
        (h, eta, source) = vault.pending();
    }

    function _assertNoPending() internal view {
        (bytes32 h, uint64 eta, uint8 source) = vault.pending();
        assertEq(h, bytes32(0), "pending hash");
        assertEq(eta, 0, "pending eta");
        assertEq(source, 0, "pending source");
    }

    function _assertPending(bytes32 h, uint64 eta, uint8 source) internal view {
        (bytes32 ph, uint64 pe, uint8 ps) = vault.pending();
        assertEq(ph, h, "pending hash");
        assertEq(pe, eta, "pending eta");
        assertEq(ps, source, "pending source");
    }

    function _approve(address guardian, bytes32 h) internal {
        vm.prank(guardian);
        vault.approveRecovery(h);
    }

    function _exec(FixtureCase memory c) internal {
        vault.execute(c.kind, c.params, _pk(c.key), c.sig);
    }

    function _flip(bytes memory b, uint256 bit) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[bit / 8] = c[bit / 8] ^ bytes1(uint8(1) << uint8(bit % 8));
    }

    function _ethParams(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encode(to, amount);
    }

    function _assertUntouched() internal view {
        assertEq(vault.nonce(), 0, "nonce consumed");
        assertEq(vault.mainKeyHash(), hMain, "main key changed");
        assertEq(address(vault).balance, 10 ether, "balance changed");
    }

    // ---------------------------------------------------------------- construction

    function test_constructorState() public view {
        assertEq(address(vault.mlDsaVerifier()), address(ml));
        assertEq(address(vault.recoveryVerifier()), address(wots));
        assertEq(vault.mainKeyHash(), hMain);
        assertEq(vault.nonce(), 0);
        assertEq(vault.recPubSeed(), recSeed);
        assertEq(vault.recRoot(), recRoot);
        assertEq(vault.guardians(0), G1);
        assertEq(vault.guardians(1), G2);
        assertEq(vault.guardians(2), G3);
        assertTrue(vault.usedRecoveryKey(keccak256(abi.encode(recSeed, recRoot))), "initial recovery key recorded");
        assertEq(vault.recoveryEpoch(), 0);
        assertEq(vault.recoveryNonce(), 0);
        assertEq(vault.guardianEpoch(), 0);
        assertEq(vault.RECOVERY_DELAY(), 48 hours);
        _assertNoPending();
        assertEq(vault.sentinel(), address(0), "no sentinel by default");
        assertFalse(vault.frozen(), "not frozen");
    }

    function test_constructorRejectsUnregisteredMainKey() public {
        vm.expectRevert(VexV2.KeyNotRegistered.selector);
        new VexV2(ml, wots, hUnreg, REC_SEED, REC_ROOT, _guardians(G1, G2, G3));
        vm.expectRevert(VexV2.KeyNotRegistered.selector);
        new VexV2(ml, wots, bytes32(0), REC_SEED, REC_ROOT, _guardians(G1, G2, G3));
    }

    function test_constructorGuardians() public {
        // All zero: guardians disabled, allowed.
        VexV2 v = new VexV2(ml, wots, hMain, REC_SEED, REC_ROOT, _guardians(address(0), address(0), address(0)));
        assertEq(v.guardians(0), address(0));
        address[3][5] memory bad = [
            _guardians(G1, G1, G3),
            _guardians(G1, G2, G1),
            _guardians(G1, G2, G2),
            _guardians(G1, address(0), G3),
            _guardians(address(0), address(0), G3)
        ];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(VexV2.BadGuardians.selector);
            new VexV2(ml, wots, hMain, REC_SEED, REC_ROOT, bad[i]);
        }
    }

    function test_receivesETH() public {
        vm.deal(FIX_ALICE, 1 ether);
        vm.prank(FIX_ALICE);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(vault).balance, 11 ether);
    }

    // ---------------------------------------------------------------- digest

    function test_digestMatchesSpec() public {
        bytes memory p = _ethParams(FIX_ALICE, 1 ether);
        assertEq(vault.digest(TRANSFER_ETH, p), _specDigest(address(vault), 0, TRANSFER_ETH, p));
        assertEq(vault.digest(6, ""), _specDigest(address(vault), 0, 6, ""));
        // And the JS-computed fixture digests agree with both (checked inside _case).
        _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        _case("rotate_next", ROTATE_MAIN, abi.encode(hNext));
    }

    function test_digestBindsChainIdAndVault() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));

        // Another vault with the same main key: different digest, signature refused.
        VexV2 twin = _deploy(TWIN, hMain, _guardians(G1, G2, G3));
        vm.deal(TWIN, 10 ether);
        assertTrue(twin.digest(c.kind, c.params) != c.digest, "digest binds the vault");
        vm.expectRevert(VexV2.InvalidSignature.selector);
        twin.execute(c.kind, c.params, pkMain, c.sig);

        // Same vault on another chain: different digest, signature refused.
        vm.chainId(84532);
        assertTrue(vault.digest(c.kind, c.params) != c.digest, "digest binds the chain id");
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.execute(c.kind, c.params, pkMain, c.sig);
        _assertUntouched();

        // Back on the signed chain the signature works.
        vm.chainId(FIX_CHAIN_ID);
        _exec(c);
        assertEq(FIX_ALICE.balance, 1.5 ether);
    }

    // ---------------------------------------------------------------- transfers

    function test_transferETH() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, TRANSFER_ETH);
        vm.prank(address(0xCAFE)); // anyone may submit (relayers welcome)
        _exec(c);
        assertEq(FIX_ALICE.balance, 1.5 ether);
        assertEq(address(vault).balance, 8.5 ether);
        assertEq(vault.nonce(), 1);
        assertEq(vault.mainKeyHash(), hMain);
    }

    function test_transferERC20() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        _exec(_case("erc20_transfer", TRANSFER_ERC20, abi.encode(FIX_TOKEN, FIX_ALICE, 40e18)));
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 40e18);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 60e18);
        assertEq(vault.nonce(), 1);
    }

    function test_transferTokenWithoutReturnValue() public {
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 100e18);
        _exec(_case("erc20_noreturn", TRANSFER_ERC20, abi.encode(FIX_NR_TOKEN, FIX_ALICE, 25e18)));
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(FIX_ALICE), 25e18);
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(address(vault)), 75e18);
    }

    function test_transferERC20ToNonContractReverts() public {
        FixtureCase memory c = _case("erc20_nocode", TRANSFER_ERC20, abi.encode(FIX_NOCODE, FIX_ALICE, 1));
        vm.expectRevert(VexV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_transferERC20InsufficientReverts() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 1e18);
        FixtureCase memory c = _case("erc20_insufficient", TRANSFER_ERC20, abi.encode(FIX_TOKEN, FIX_ALICE, 1000e18));
        vm.expectRevert(VexV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 1e18);
    }

    function test_transferMoreThanBalanceReverts() public {
        FixtureCase memory c = _case("eth_too_much", TRANSFER_ETH, _ethParams(FIX_ALICE, 11 ether));
        vm.expectRevert(VexV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_transferToRejectingReceiverReverts() public {
        FixtureCase memory c = _case("eth_rejected", TRANSFER_ETH, _ethParams(FIX_REJECT, 1 ether));
        vm.expectRevert(VexV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
    }

    // ---------------------------------------------------------------- main key rotation

    function test_rotateMain() public {
        FixtureCase memory c = _case("rotate_next", ROTATE_MAIN, abi.encode(hNext));
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, ROTATE_MAIN);
        vm.expectEmit(false, false, false, true, address(vault));
        emit MainKeyRotated(hNext);
        _exec(c);
        assertEq(vault.mainKeyHash(), hNext);
        assertEq(vault.nonce(), 1);

        // The old key is refused even with a valid signature over the current digest.
        bytes memory p = _ethParams(FIX_ALICE, 1 ether);
        FixtureCase memory old = _case("main_after_rotate", TRANSFER_ETH, p);
        assertEq(old.key, "main");
        vm.expectRevert(VexV2.WrongKey.selector);
        vault.execute(TRANSFER_ETH, p, pkMain, old.sig);
        // ...and it cannot pass by presenting the new key with the old key's signature.
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, p, pkNext, old.sig);

        // The new key works.
        FixtureCase memory nw = _case("next_after_rotate", TRANSFER_ETH, p);
        assertEq(nw.key, "next");
        _exec(nw);
        assertEq(FIX_ALICE.balance, 1 ether);
        assertEq(vault.nonce(), 2);
    }

    function test_rotateToUnregisteredReverts() public {
        FixtureCase memory c = _case("rotate_unregistered", ROTATE_MAIN, abi.encode(hUnreg));
        vm.expectRevert(VexV2.KeyNotRegistered.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_rotateToZeroReverts() public {
        FixtureCase memory c = _case("rotate_zero", ROTATE_MAIN, abi.encode(bytes32(0)));
        vm.expectRevert(VexV2.KeyNotRegistered.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_rotateToSameReverts() public {
        FixtureCase memory c = _case("rotate_same", ROTATE_MAIN, abi.encode(hMain));
        vm.expectRevert(VexV2.SameKey.selector);
        _exec(c);
        _assertUntouched();
    }

    // ---------------------------------------------------------------- migration

    function test_migrateMovesEverything() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 7e18);
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 9e18);
        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (FIX_TOKEN, FIX_NR_TOKEN);
        FixtureCase memory c = _case("migrate", MIGRATE, abi.encode(FIX_NEW_VAULT, tokens));
        vm.expectEmit(false, false, false, true, address(vault));
        emit Migrated(FIX_NEW_VAULT);
        _exec(c);
        assertEq(FIX_NEW_VAULT.balance, 10 ether);
        assertEq(address(vault).balance, 0);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_NEW_VAULT), 7e18);
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(FIX_NEW_VAULT), 9e18);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 0);
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(address(vault)), 0);
        assertEq(vault.nonce(), 1);
    }

    function test_migrateNonContractTokenReverts() public {
        address[] memory tokens = new address[](1);
        tokens[0] = FIX_NOCODE;
        FixtureCase memory c = _case("migrate_nocode", MIGRATE, abi.encode(FIX_NEW_VAULT, tokens));
        vm.expectRevert(VexV2.TransferFailed.selector);
        _exec(c);
        _assertUntouched();
    }

    // ---------------------------------------------------------------- authorisation

    function test_replayFails() public {
        FixtureCase memory c0 = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        // A signature for the next nonce is refused before its turn.
        FixtureCase memory c1 = _caseAt("eth_transfer_n1", TRANSFER_ETH, _ethParams(FIX_ALICE, 2 ether), 1);
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.execute(c1.kind, c1.params, pkMain, c1.sig);

        _exec(c0);
        // Exact replay of the executed call: nonce moved, digest changed.
        vm.expectRevert(VexV2.InvalidSignature.selector);
        _exec(c0);
        assertEq(vault.nonce(), 1);

        _exec(_case("eth_transfer_n1", TRANSFER_ETH, _ethParams(FIX_ALICE, 2 ether)));
        assertEq(FIX_ALICE.balance, 3.5 ether);
        assertEq(vault.nonce(), 2);
    }

    /// @dev Review focus: a pk that does not hash to mainKeyHash must revert, even with a valid signature by it.
    function test_wrongKeyReverts() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        // A registered key with a valid signature over the exact current digest.
        FixtureCase memory byNext = _fixtureCase("eth_transfer_by_next");
        assertEq(byNext.digest, c.digest);
        assertTrue(ml.verifyWithContext(pkNext, "VEX_V2", byNext.digest, byNext.sig), "the signature itself is valid");
        vm.expectRevert(VexV2.WrongKey.selector);
        vault.execute(c.kind, c.params, pkNext, byNext.sig);
        // Unregistered key, truncated / extended / empty / bit-flipped main key.
        bytes memory shortPk = new bytes(pkMain.length - 1);
        for (uint256 i; i < shortPk.length; ++i) shortPk[i] = pkMain[i];
        bytes[5] memory bad = [pkUnreg, shortPk, bytes.concat(pkMain, hex"00"), bytes(""), _flip(pkMain, 8 * 100)];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(VexV2.WrongKey.selector);
            vault.execute(c.kind, c.params, bad[i], c.sig);
        }
        _assertUntouched();
        _exec(c);
        assertEq(FIX_ALICE.balance, 1.5 ether);
    }

    /// @dev Review focus: a signature of the wrong length must revert, never pass.
    function test_wrongSigLengthReverts() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        bytes memory shortSig = new bytes(SIG_BYTES - 1);
        for (uint256 i; i < shortSig.length; ++i) shortSig[i] = c.sig[i];
        bytes[5] memory bad =
            [shortSig, bytes.concat(c.sig, hex"00"), bytes.concat(c.sig, c.sig), bytes(""), new bytes(SIG_BYTES)];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(VexV2.InvalidSignature.selector);
            vault.execute(c.kind, c.params, pkMain, bad[i]);
        }
        _assertUntouched();
    }

    function test_tamperedSigReverts() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        uint256[6] memory bits = [uint256(0), 47 * 8 + 7, 48 * 8, 1000 * 8 + 3, 3248 * 8, 3308 * 8 + 7];
        for (uint256 i; i < bits.length; ++i) {
            vm.expectRevert(VexV2.InvalidSignature.selector);
            vault.execute(c.kind, c.params, pkMain, _flip(c.sig, bits[i]));
        }
        // The signature over other params, or the same params under another kind.
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.execute(TRANSFER_ETH, _ethParams(FIX_ALICE, 2 ether), pkMain, c.sig);
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.execute(MIGRATE, c.params, pkMain, c.sig);
        _assertUntouched();
        _exec(c);
        assertEq(FIX_ALICE.balance, 1.5 ether);
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzz_tamperedSigReverts(uint256 bit) public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        bit = bound(bit, 0, SIG_BYTES * 8 - 1);
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.execute(c.kind, c.params, pkMain, _flip(c.sig, bit));
    }

    function test_unknownKindReverts() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        // Kinds 0-11 exist; anything above 11 is unknown, checked before the key and the signature.
        uint8[5] memory kinds = [uint8(12), 13, 64, 128, 255];
        for (uint256 i; i < kinds.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(VexV2.UnknownKind.selector, kinds[i]));
            vault.execute(kinds[i], c.params, pkMain, c.sig);
        }
        // Kinds 8 and 9 pass the gate: the signature (made for kind 0) is checked and fails.
        for (uint8 k = 8; k <= 9; ++k) {
            vm.expectRevert(VexV2.InvalidSignature.selector);
            vault.execute(k, c.params, pkMain, c.sig);
        }
        _assertUntouched();
    }

    // ---------------------------------------------------------------- recovery: construction and digest

    function test_constructorRejectsZeroRecoveryKey() public {
        vm.expectRevert(VexV2.BadRecoveryKey.selector);
        new VexV2(ml, wots, hMain, bytes32(0), REC_ROOT, _guardians(G1, G2, G3));
        vm.expectRevert(VexV2.BadRecoveryKey.selector);
        new VexV2(ml, wots, hMain, REC_SEED, bytes32(0), _guardians(G1, G2, G3));
        vm.expectRevert(VexV2.BadRecoveryKey.selector);
        new VexV2(ml, wots, hMain, bytes32(0), bytes32(0), _guardians(G1, G2, G3));
    }

    function test_constructorEmitsConfiguration() public {
        vm.expectEmit(false, false, false, true);
        emit RecoverySet(REC_SEED, REC_ROOT);
        vm.expectEmit(false, false, false, true);
        emit GuardiansSet(_guardians(G1, G2, G3));
        new VexV2(ml, wots, hMain, REC_SEED, REC_ROOT, _guardians(G1, G2, G3));
    }

    function test_recoveryDigestMatchesSpec() public {
        // Digests computed in JS from the formula (fixture) == Solidity formula == vault.
        (uint256 rn, bytes32 h, bytes32 d) = _fixtureRecoveryDigest("rn0_next");
        assertEq(rn, 0);
        assertEq(h, hNext);
        assertEq(_specRecoveryDigest(address(vault), rn, h), d, "spec rn0");
        assertEq(vault.recoveryDigest(h), d, "vault rn0");

        (rn, h, d) = _fixtureRecoveryDigest("rn7_zero");
        assertEq(_specRecoveryDigest(address(vault), rn, h), d, "spec rn7");

        _propose(0, hNext); // recoveryNonce 0 -> 1
        (rn, h, d) = _fixtureRecoveryDigest("rn1_third");
        assertEq(vault.recoveryNonce(), rn);
        assertEq(h, hThird);
        assertEq(vault.recoveryDigest(h), d, "vault rn1");

        // Binds the chain id and the vault; differs from the action digest domain.
        vm.chainId(84532);
        assertTrue(vault.recoveryDigest(h) != d, "binds the chain id");
        vm.chainId(FIX_CHAIN_ID);
        VexV2 twin = _deploy(TWIN, hMain, _guardians(G1, G2, G3));
        assertEq(twin.recoveryDigest(hNext), _specRecoveryDigest(TWIN, 0, hNext));
        assertTrue(twin.recoveryDigest(hNext) != _specRecoveryDigest(address(vault), 0, hNext), "binds the vault");
    }

    // ---------------------------------------------------------------- recovery key: propose / finalize

    function test_proposeThenFinalizeAtEta() public {
        uint64 eta = uint64(T0) + DELAY;
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoveryProposed(hNext, eta, SOURCE_RECOVERY_KEY);
        vm.prank(address(0xCAFE)); // anyone may submit the recovery signature
        _propose(0, hNext);
        _assertPending(hNext, eta, SOURCE_RECOVERY_KEY);
        assertEq(vault.recoveryNonce(), 1);
        assertTrue(vault.isRecoveryLeafUsed(0));
        assertEq(vault.recUsedBitmap(0), 1);
        assertEq(vault.mainKeyHash(), hMain, "nothing changes before finalize");

        vm.warp(eta - 1);
        vm.expectRevert(VexV2.TooEarly.selector);
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hMain);

        vm.warp(eta);
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoveryFinalized(hNext);
        vm.prank(address(0xCAFE)); // anyone may finalize
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hNext);
        assertEq(vault.nonce(), 0, "finalize does not touch the action nonce");
        assertEq(vault.guardianEpoch(), 1, "finalize bumps the approval epoch");
        _assertNoPending();

        // Finalize twice.
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();

        // The old main key is refused, the new one works (same nonce 0).
        FixtureCase memory old = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        vm.expectRevert(VexV2.WrongKey.selector);
        _exec(old);
        FixtureCase memory nw = _case("eth_transfer_by_next", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        vault.execute(nw.kind, nw.params, pkNext, nw.sig);
        assertEq(FIX_ALICE.balance, 1.5 ether);
        assertEq(vault.nonce(), 1);
    }

    function test_finalizeLongAfterEta() public {
        _propose(0, hThird);
        vm.warp(T0 + 365 days);
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hThird);
    }

    function test_finalizeWithoutProposalReverts() public {
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();
        vm.warp(T0 + 30 days);
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();
    }

    /// @dev Defence in depth: registration is permanent, but finalize re-checks it (mocked here).
    function test_finalizeRechecksRegistration() public {
        _propose(0, hNext);
        vm.warp(T0 + DELAY);
        vm.mockCall(address(ml), abi.encodeCall(IMlDsa65Verifier.isRegistered, (hNext)), abi.encode(false));
        vm.expectRevert(VexV2.KeyNotRegistered.selector);
        vault.finalizeRecovery();
        vm.clearMockedCalls();
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hNext);
    }

    /// @dev A valid recovery signature that names a key the vault cannot take makes no proposal, but its leaf (now
    /// public) and the recovery nonce are spent: RecoveryRejected reports the leaf and the reason. The same
    /// signature can never be used again.
    function test_proposeToBadKeyIsRejectedAndBurnsLeaf() public {
        bytes32[3] memory bad = [hUnreg, bytes32(0), hMain];
        bytes4[3] memory errs =
            [VexV2.KeyNotRegistered.selector, VexV2.KeyNotRegistered.selector, VexV2.SameKey.selector];
        for (uint256 i; i < 3; ++i) {
            bytes memory sig = _recSig(rec0, uint32(i), bad[i]); // a valid recovery signature over that very key
            vm.expectEmit(false, false, false, true, address(vault));
            emit VexV2.RecoveryRejected(bad[i], i, errs[i]);
            vault.proposeRecovery(bad[i], sig);
            assertEq(vault.recoveryNonce(), i + 1);
            assertTrue(vault.isRecoveryLeafUsed(i), "a public signature's leaf is burned");
            vm.expectRevert(VexV2.InvalidSignature.selector); // the nonce it signed is gone
            vault.proposeRecovery(bad[i], sig);
        }
        _assertNoPending();
        // The next leaf still proposes normally.
        _propose(3, hNext);
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_RECOVERY_KEY);
    }

    function test_secondProposalWhilePendingIsRejectedAndBurnsLeaf() public {
        _propose(0, hNext);
        bytes memory sig = _recSig(rec0, 1, hThird);
        vm.expectEmit(false, false, false, true, address(vault));
        emit VexV2.RecoveryRejected(hThird, 1, VexV2.RecoveryPending.selector);
        vault.proposeRecovery(hThird, sig);
        assertEq(vault.recoveryNonce(), 2);
        assertTrue(vault.isRecoveryLeafUsed(1));
        // Re-sending it changes nothing more: its nonce is gone.
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.proposeRecovery(hThird, sig);
        // Guardians cannot open (or pre-approve) a second one either.
        vm.prank(G1);
        vm.expectRevert(VexV2.RecoveryPending.selector);
        vault.approveRecovery(hThird);
        assertEq(vault.approvals(0, hThird), 0);
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_RECOVERY_KEY);
    }

    /// @dev Once replaced, a main key can never come back: not by recovery (rejected, leaf spent) nor by guardians.
    function test_earlierMainKeyCannotReturn() public {
        assertTrue(vault.usedMainKey(hMain));
        assertFalse(vault.usedMainKey(hNext));
        _propose(0, hNext);
        vm.warp(T0 + DELAY);
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hNext);
        assertTrue(vault.usedMainKey(hNext));

        bytes memory sig = _recSig(rec0, 1, hMain);
        vm.expectEmit(false, false, false, true, address(vault));
        emit VexV2.RecoveryRejected(hMain, 1, VexV2.KeyAlreadyUsed.selector);
        vault.proposeRecovery(hMain, sig);
        _assertNoPending();

        _approve(G1, hThird); // an unrelated approval is fine
        vm.prank(G2);
        vm.expectRevert(VexV2.KeyAlreadyUsed.selector);
        vault.approveRecovery(hMain);
        assertEq(vault.mainKeyHash(), hNext);
    }

    /// @dev A main-key signature made with the empty ML-DSA context (valid as such) is refused by the vault, which
    /// verifies with the context "VEX_V2" only.
    function test_emptyContextSignatureRefused() public {
        FixtureCase memory c = _case("eth_transfer", TRANSFER_ETH, _ethParams(FIX_ALICE, 1.5 ether));
        assertTrue(ml.verifyWithContext(_pk(c.key), "VEX_V2", c.digest, c.sig), "fixture signs with the context");
        assertFalse(ml.verify(_pk(c.key), c.digest, c.sig), "and is not an empty-context signature");
    }

    function test_proposeBadSignatureReverts() public {
        bytes memory good = _recSig(rec0, 0, hNext);
        assertEq(good.length, WOTS_SIG_BYTES);
        bytes memory shortSig = new bytes(WOTS_SIG_BYTES - 1);
        for (uint256 i; i < shortSig.length; ++i) shortSig[i] = good[i];
        SparseWotsTree other = _recoveryTree("rec1"); // a genuine key, but not this vault's
        bytes[7] memory bad = [
            shortSig,
            bytes.concat(good, hex"00"),
            bytes(""),
            _flip(good, 8 * 100 + 1),
            _flip(good, 8 * 2495),
            other.signLeaf(0, vault.recoveryDigest(hNext)),
            _recSig(rec0, 0, hThird) // signature over another key hash
        ];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(VexV2.InvalidSignature.selector);
            vault.proposeRecovery(hNext, bad[i]);
        }
        // A main-key style digest signed by the recovery key is not a recovery digest.
        bytes memory wrongDomain = rec0.signLeaf(0, vault.digest(ROTATE_MAIN, abi.encode(hNext)));
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.proposeRecovery(hNext, wrongDomain);

        assertEq(vault.recoveryNonce(), 0);
        assertEq(vault.recUsedBitmap(0), 0);
        _assertNoPending();
        vault.proposeRecovery(hNext, good);
    }

    /// @dev The vault trusts only `ok`: a verifier answer (false, valid-looking leaf) or (true, leaf >= 1024) is refused.
    function test_proposeTrustsOnlyOk() public {
        bytes memory sig = _recSig(rec0, 0, hNext);
        bytes memory call_ =
            abi.encodeCall(IPQVerifier.verify, (abi.encode(recSeed, recRoot), vault.recoveryDigest(hNext), sig));
        vm.mockCall(address(wots), call_, abi.encode(false, uint256(0)));
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.proposeRecovery(hNext, sig);
        vm.mockCall(address(wots), call_, abi.encode(true, uint256(1024)));
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.proposeRecovery(hNext, sig);
        vm.clearMockedCalls();
        assertEq(vault.recoveryNonce(), 0);
        _assertNoPending();
        vault.proposeRecovery(hNext, sig);
    }

    function test_recoverySigBindsChainAndVault() public {
        bytes memory sig = _recSig(rec0, 0, hNext);
        VexV2 twin = _deploy(TWIN, hMain, _guardians(G1, G2, G3)); // same recovery key, other address
        vm.expectRevert(VexV2.InvalidSignature.selector);
        twin.proposeRecovery(hNext, sig);
        vm.chainId(84532);
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.proposeRecovery(hNext, sig);
        vm.chainId(FIX_CHAIN_ID);
        vault.proposeRecovery(hNext, sig);
    }

    function test_recoveryLastLeafMayPropose() public {
        _propose(1023, hNext);
        assertTrue(vault.isRecoveryLeafUsed(1023));
        assertEq(vault.recUsedBitmap(3), uint256(1) << 255);
        assertFalse(vault.isRecoveryLeafUsed(1024), "out of range reports false");
    }

    // ---------------------------------------------------------------- cancel

    /// @dev Review focus: the main key can cancel at exactly eta, before finalize lands.
    function test_mainKeyCancelsAtEta() public {
        _propose(0, hNext);
        uint64 eta = uint64(T0) + DELAY;
        vm.warp(eta);
        FixtureCase memory c = _case("cancel_n0", CANCEL_RECOVERY, "");
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, CANCEL_RECOVERY);
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoveryCancelled(hNext);
        _exec(c);
        _assertNoPending();
        assertEq(vault.nonce(), 1);
        assertEq(vault.guardianEpoch(), 1);
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();
        vm.warp(eta + 30 days);
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hMain);
    }

    function test_cancelNeedsTheMainKey() public {
        _propose(0, hNext);
        FixtureCase memory byNext = _fixtureCase("cancel_by_next_n0"); // the proposed key cannot cancel
        assertEq(byNext.digest, _specDigest(address(vault), 0, CANCEL_RECOVERY, ""));
        vm.expectRevert(VexV2.WrongKey.selector);
        vault.execute(CANCEL_RECOVERY, "", pkNext, byNext.sig);
        FixtureCase memory c = _case("cancel_n0", CANCEL_RECOVERY, "");
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.execute(CANCEL_RECOVERY, "", pkMain, _flip(c.sig, 77));
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_RECOVERY_KEY);
    }

    function test_cancelWithoutPendingWipesApprovals() public {
        _approve(G1, hNext);
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoveryCancelled(bytes32(0));
        _exec(_case("cancel_n0", CANCEL_RECOVERY, ""));
        assertEq(vault.guardianEpoch(), 1);
        assertEq(vault.nonce(), 1);
        _approve(G2, hNext);
        _assertNoPending(); // G1's approval from before the cancel does not count
    }

    function test_recoverySigReplayAfterCancelFails() public {
        bytes32 d0 = vault.recoveryDigest(hNext);
        bytes memory sig = _recSig(rec0, 0, hNext);
        vault.proposeRecovery(hNext, sig);
        _exec(_case("cancel_n0", CANCEL_RECOVERY, ""));
        assertEq(vault.recoveryNonce(), 1);
        assertTrue(vault.recoveryDigest(hNext) != d0, "recoveryNonce moved: new digest");
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.proposeRecovery(hNext, sig);
        _assertNoPending();
        // A fresh leaf over the new digest works.
        _propose(1, hNext);
        assertEq(vault.recoveryNonce(), 2);
    }

    function test_recoveryLeafReuseReverts() public {
        _propose(0, hNext);
        _exec(_case("cancel_n0", CANCEL_RECOVERY, ""));
        // Leaf 0 signing the new (valid) digest: refused, it signed before.
        bytes memory again = _recSig(rec0, 0, hNext);
        vm.expectRevert(abi.encodeWithSelector(VexV2.LeafUsed.selector, 0));
        vault.proposeRecovery(hNext, again);
        assertEq(vault.recoveryNonce(), 1);
        _assertNoPending();
        _propose(1, hNext);
        assertEq(vault.recUsedBitmap(0), 3);
    }

    // ---------------------------------------------------------------- guardians

    function test_twoGuardiansCreateProposal() public {
        vm.expectEmit(false, false, false, true, address(vault));
        emit GuardianApproved(G1, hNext);
        _approve(G1, hNext);
        _assertNoPending();
        assertEq(vault.approvals(0, hNext), 1);

        uint64 eta = uint64(T0) + DELAY;
        vm.expectEmit(false, false, false, true, address(vault));
        emit GuardianApproved(G3, hNext);
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoveryProposed(hNext, eta, SOURCE_GUARDIANS);
        _approve(G3, hNext);
        _assertPending(hNext, eta, SOURCE_GUARDIANS);
        assertEq(vault.approvals(0, hNext), 5);
        assertEq(vault.recoveryNonce(), 0, "guardian proposals use no recovery leaf");

        vm.warp(eta - 1);
        vm.expectRevert(VexV2.TooEarly.selector);
        vault.finalizeRecovery();
        vm.warp(eta);
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hNext);
        assertEq(vault.nonce(), 0);
    }

    /// @dev Review focus: one guardian is never counted twice.
    function test_sameGuardianTwiceDoesNotCreateProposal() public {
        _approve(G2, hNext);
        vm.prank(G2);
        vm.expectRevert(VexV2.AlreadyApproved.selector);
        vault.approveRecovery(hNext);
        _assertNoPending();
        assertEq(vault.approvals(0, hNext), 2);
    }

    function test_approvalsForDifferentKeysDoNotCombine() public {
        _approve(G1, hNext);
        _approve(G2, hThird);
        _assertNoPending();
        _approve(G3, hThird);
        _assertPending(hThird, uint64(T0) + DELAY, SOURCE_GUARDIANS);
    }

    /// @dev Review focus: approvals do not survive a guardian change.
    function test_approvalsBeforeSetGuardiansDoNotCount() public {
        _approve(G1, hNext);
        FixtureCase memory c = _case("set_guardians_n0", SET_GUARDIANS, abi.encode(_guardians(G1, G2, G4)));
        vm.expectEmit(false, false, false, true, address(vault));
        emit GuardiansSet(_guardians(G1, G2, G4));
        _exec(c);
        assertEq(vault.guardians(2), G4);
        assertEq(vault.guardianEpoch(), 1);
        assertEq(vault.nonce(), 1);

        _approve(G2, hNext);
        _assertNoPending(); // G1's old approval is gone
        vm.prank(G3); // removed guardian
        vm.expectRevert(VexV2.NotGuardian.selector);
        vault.approveRecovery(hNext);
        _approve(G4, hNext);
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_GUARDIANS);
    }

    function test_setGuardiansToSameSetStillResetsApprovals() public {
        _approve(G1, hNext);
        _exec(_case("set_guardians_same_n0", SET_GUARDIANS, abi.encode(_guardians(G1, G2, G3))));
        _approve(G2, hNext);
        _assertNoPending();
    }

    /// @dev Review focus: approvals do not survive a cancel.
    function test_approvalsBeforeCancelDoNotCount() public {
        _approve(G1, hNext);
        _approve(G2, hNext); // proposal
        _exec(_case("cancel_n0", CANCEL_RECOVERY, ""));
        _assertNoPending();
        _approve(G3, hNext);
        _assertNoPending(); // G1 and G2 from before the cancel do not count
        _approve(G1, hNext); // a fresh second approval does
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_GUARDIANS);
    }

    function test_approvalsBeforeFinalizeDoNotCount() public {
        _approve(G1, hThird);
        _propose(0, hNext);
        vm.warp(T0 + DELAY);
        vault.finalizeRecovery();
        _approve(G2, hThird);
        _assertNoPending();
    }

    function test_nonGuardianReverts() public {
        address[3] memory others = [address(0xBAD), address(0), address(vault)];
        for (uint256 i; i < 3; ++i) {
            vm.prank(others[i]);
            vm.expectRevert(VexV2.NotGuardian.selector);
            vault.approveRecovery(hNext);
        }
    }

    function test_guardiansDisabledRefuseEveryApproval() public {
        _exec(_case("set_guardians_none_n0", SET_GUARDIANS, abi.encode(_guardians(address(0), address(0), address(0)))));
        address[5] memory who = [G1, G2, G3, address(0), address(0xBAD)];
        for (uint256 i; i < who.length; ++i) {
            vm.prank(who[i]);
            vm.expectRevert(VexV2.NotGuardian.selector);
            vault.approveRecovery(hNext);
        }
        // Same for a vault created without guardians.
        VexV2 v = new VexV2(ml, wots, hMain, REC_SEED, REC_ROOT, _guardians(address(0), address(0), address(0)));
        vm.prank(address(0));
        vm.expectRevert(VexV2.NotGuardian.selector);
        v.approveRecovery(hNext);
    }

    function test_setGuardiansBadReverts() public {
        string[4] memory names =
            ["set_guardians_dup_n0", "set_guardians_dup2_n0", "set_guardians_zero_n0", "set_guardians_zero2_n0"];
        address[3][4] memory sets = [
            _guardians(G1, G2, G1),
            _guardians(G4, G4, G3),
            _guardians(G1, address(0), G3),
            _guardians(address(0), address(0), G3)
        ];
        for (uint256 i; i < 4; ++i) {
            FixtureCase memory c = _case(names[i], SET_GUARDIANS, abi.encode(sets[i]));
            vm.expectRevert(VexV2.BadGuardians.selector);
            _exec(c);
        }
        _assertUntouched();
        assertEq(vault.guardians(0), G1);
        assertEq(vault.guardianEpoch(), 0);
    }

    function test_approveToBadKeyReverts() public {
        bytes32[3] memory bad = [hUnreg, bytes32(0), hMain];
        bytes4[3] memory errs =
            [VexV2.KeyNotRegistered.selector, VexV2.KeyNotRegistered.selector, VexV2.SameKey.selector];
        for (uint256 i; i < 3; ++i) {
            vm.prank(G1);
            vm.expectRevert(errs[i]);
            vault.approveRecovery(bad[i]);
        }
    }

    // ---------------------------------------------------------------- SetRecovery

    function test_setRecoveryInstallsFreshKey() public {
        _propose(0, hNext);
        _exec(_case("cancel_n0", CANCEL_RECOVERY, ""));
        SparseWotsTree rec1 = _recoveryTree("rec1");
        (bytes32 ps1, bytes32 rt1) = rec1.key();
        FixtureCase memory c = _case("set_recovery_rec1_n1", SET_RECOVERY, abi.encode(ps1, rt1));
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoverySet(ps1, rt1);
        _exec(c);
        assertEq(vault.recPubSeed(), ps1);
        assertEq(vault.recRoot(), rt1);
        assertEq(vault.recoveryEpoch(), 1);
        assertTrue(vault.usedRecoveryKey(keccak256(abi.encode(ps1, rt1))));
        assertEq(vault.recoveryNonce(), 1, "SetRecovery does not move the recovery nonce");

        // The old recovery key no longer signs.
        bytes memory oldSig = _recSig(rec0, 1, hNext);
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.proposeRecovery(hNext, oldSig);
        // The new key starts with an empty bitmap: its leaf 0 works although leaf 0 of the old key was used.
        assertFalse(vault.isRecoveryLeafUsed(0));
        vault.proposeRecovery(hNext, _recSig(rec1, 0, hNext));
        assertEq(vault.recUsedBitmap(4), 1, "epoch 1 words start at 4");
        assertEq(vault.recUsedBitmap(0), 1, "epoch 0 words untouched");
    }

    function test_setRecoveryRefusesInstalledKeys() public {
        FixtureCase memory cur = _case("set_recovery_rec0_n0", SET_RECOVERY, abi.encode(recSeed, recRoot));
        vm.expectRevert(VexV2.KeyAlreadyUsed.selector);
        _exec(cur);
        _assertUntouched();

        SparseWotsTree rec1 = _recoveryTree("rec1");
        (bytes32 ps1, bytes32 rt1) = rec1.key();
        _exec(_case("set_recovery_rec1_n0", SET_RECOVERY, abi.encode(ps1, rt1)));
        FixtureCase memory back = _case("set_recovery_rec0_n1", SET_RECOVERY, abi.encode(recSeed, recRoot));
        vm.expectRevert(VexV2.KeyAlreadyUsed.selector);
        _exec(back);
        assertEq(vault.recPubSeed(), ps1);
        assertEq(vault.recoveryEpoch(), 1);
        assertEq(vault.nonce(), 1);
    }

    function test_setRecoveryRejectsZero() public {
        SparseWotsTree rec1 = _recoveryTree("rec1");
        (bytes32 ps1, bytes32 rt1) = rec1.key();
        FixtureCase memory c = _case("set_recovery_zero_seed_n0", SET_RECOVERY, abi.encode(bytes32(0), rt1));
        vm.expectRevert(VexV2.BadRecoveryKey.selector);
        _exec(c);
        c = _case("set_recovery_zero_root_n0", SET_RECOVERY, abi.encode(ps1, bytes32(0)));
        vm.expectRevert(VexV2.BadRecoveryKey.selector);
        _exec(c);
        _assertUntouched();
        assertEq(vault.recoveryEpoch(), 0);
    }

    // ---------------------------------------------------------------- main-key actions while a proposal is pending

    /// @dev Review I1: replacing a leaked recovery key also kills the proposal it made, in the same transaction.
    function test_setRecoveryClearsPending() public {
        _propose(0, hNext);
        FixtureRecoveryKey memory r1 = _fixtureRecoveryKey("rec1");
        FixtureCase memory c = _case("set_recovery_rec1_n0", SET_RECOVERY, abi.encode(r1.pubSeed, r1.root));
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoverySet(r1.pubSeed, r1.root);
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoveryCancelled(hNext);
        _exec(c);
        _assertNoPending();
        assertEq(vault.guardianEpoch(), 1);
        vm.warp(T0 + DELAY);
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();
        vm.warp(T0 + 30 days);
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hMain);
    }

    /// @dev Review I1: replacing colluding guardians also kills the proposal they made.
    function test_setGuardiansClearsPending() public {
        _approve(G1, hNext);
        _approve(G2, hNext);
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_GUARDIANS);
        FixtureCase memory c = _case("set_guardians_n0", SET_GUARDIANS, abi.encode(_guardians(G1, G2, G4)));
        vm.expectEmit(false, false, false, true, address(vault));
        emit GuardiansSet(_guardians(G1, G2, G4));
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoveryCancelled(hNext);
        _exec(c);
        _assertNoPending();
        vm.warp(T0 + DELAY);
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hMain);
        // And the old approvals do not revive it.
        _approve(G1, hNext);
        _assertNoPending();
    }

    /// @dev Review M1: a rotation is not silently overwritten by a later finalize.
    function test_rotateMainClearsPending() public {
        _propose(0, hThird);
        FixtureCase memory c = _case("rotate_next", ROTATE_MAIN, abi.encode(hNext));
        vm.expectEmit(false, false, false, true, address(vault));
        emit MainKeyRotated(hNext);
        vm.expectEmit(false, false, false, true, address(vault));
        emit RecoveryCancelled(hThird);
        _exec(c);
        _assertNoPending();
        assertEq(vault.guardianEpoch(), 1);
        vm.warp(T0 + DELAY);
        vm.expectRevert(VexV2.NoPendingRecovery.selector);
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hNext);
    }

    /// @dev Review M1: a stale lone guardian approval does not survive a rotation; with nothing pending, no
    /// RecoveryCancelled is emitted by RotateMain / SetRecovery / SetGuardians.
    function test_rotateMainWipesLoneApprovalWithoutCancelEvent() public {
        _approve(G1, hThird);
        vm.recordLogs();
        _exec(_case("rotate_next", ROTATE_MAIN, abi.encode(hNext)));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != RecoveryCancelled.selector, "no RecoveryCancelled without a proposal");
        }
        assertEq(vault.guardianEpoch(), 1);
        _approve(G2, hThird);
        _assertNoPending(); // G1's approval from before the rotation does not count
    }

    function test_setGuardiansWithoutPendingEmitsNoCancel() public {
        vm.recordLogs();
        _exec(_case("set_guardians_n0", SET_GUARDIANS, abi.encode(_guardians(G1, G2, G4))));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(logs[i].topics[0] != RecoveryCancelled.selector, "no RecoveryCancelled without a proposal");
        }
    }

    /// @dev Migrate leaves a pending proposal in place (documented: the app cancels first). The proposal then
    /// only controls an emptied vault.
    function test_migrateKeepsPending() public {
        _propose(0, hNext);
        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (FIX_TOKEN, FIX_NR_TOKEN);
        _exec(_case("migrate", MIGRATE, abi.encode(FIX_NEW_VAULT, tokens)));
        assertEq(FIX_NEW_VAULT.balance, 10 ether);
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_RECOVERY_KEY);
        assertEq(vault.guardianEpoch(), 0);
    }

    // ---------------------------------------------------------------- sentinel freeze (kinds 10-11)

    /// @dev Installs FIX_S1 as the sentinel (nonce 0 -> 1) and has it freeze the vault.
    function _setSentinelAndFreeze() internal {
        _exec(_case("set_sentinel_n0", SET_SENTINEL, abi.encode(FIX_S1)));
        vm.prank(FIX_S1);
        vault.freeze();
        assertTrue(vault.frozen(), "frozen");
        assertEq(vault.nonce(), 1);
    }

    function _assertFreezeRefused(address who) internal {
        vm.prank(who);
        vm.expectRevert(VexV2.NotSentinel.selector);
        vault.freeze();
    }

    function test_setSentinel() public {
        FixtureCase memory c = _case("set_sentinel_n0", SET_SENTINEL, abi.encode(FIX_S1));
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, SET_SENTINEL);
        vm.expectEmit(false, false, false, true, address(vault));
        emit SentinelSet(FIX_S1);
        _exec(c);
        assertEq(vault.sentinel(), FIX_S1);
        assertFalse(vault.frozen(), "setting a sentinel does not freeze");
        assertEq(vault.nonce(), 1);
        assertEq(vault.guardianEpoch(), 0, "SetSentinel does not touch recovery");
    }

    function test_sentinelFreezesIdempotently() public {
        _exec(_case("set_sentinel_n0", SET_SENTINEL, abi.encode(FIX_S1)));
        for (uint256 i; i < 2; ++i) {
            // Freezing a frozen vault is fine: same state, event again.
            vm.expectEmit(false, false, false, true, address(vault));
            emit VaultFrozen(FIX_S1);
            vm.prank(FIX_S1);
            vault.freeze();
            assertTrue(vault.frozen());
        }
        assertEq(vault.nonce(), 1, "freeze consumes no nonce");
        assertEq(vault.mainKeyHash(), hMain);
        assertEq(vault.sentinel(), FIX_S1);
        assertEq(address(vault).balance, 10 ether);
    }

    function test_freezeByNonSentinelReverts() public {
        _exec(_case("set_sentinel_n0", SET_SENTINEL, abi.encode(FIX_S1)));
        address[6] memory others = [FIX_ALICE, G1, FIX_S2, address(vault), address(this), address(0)];
        for (uint256 i; i < others.length; ++i) {
            _assertFreezeRefused(others[i]);
        }
        assertFalse(vault.frozen());
    }

    function test_sentinelDisabledRefusesEveryCaller() public {
        address[6] memory callers = [address(0), FIX_S1, FIX_ALICE, G1, address(vault), address(this)];
        // No sentinel by default.
        for (uint256 i; i < callers.length; ++i) {
            _assertFreezeRefused(callers[i]);
        }
        // A sentinel that was set, then disabled with SetSentinel(0), can no longer freeze; nor can anyone else.
        _exec(_case("set_sentinel_n0", SET_SENTINEL, abi.encode(FIX_S1)));
        vm.expectEmit(false, false, false, true, address(vault));
        emit SentinelSet(address(0));
        _exec(_case("set_sentinel_zero_n1", SET_SENTINEL, abi.encode(address(0))));
        assertEq(vault.sentinel(), address(0));
        for (uint256 i; i < callers.length; ++i) {
            _assertFreezeRefused(callers[i]);
        }
        assertFalse(vault.frozen());
    }

    /// @dev Review focus: a frozen vault refuses every main-key spend (kinds 0, 1, 3), even validly signed, and
    /// consumes no nonce. Unfreeze by the main key is the way out; spends then work again.
    function test_frozenRefusesSpendsUntilUnfreeze() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 100e18);
        _setSentinelAndFreeze();

        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (FIX_TOKEN, FIX_NR_TOKEN);
        FixtureCase[3] memory spends = [
            _case("frozen_eth_n1", TRANSFER_ETH, _ethParams(FIX_ALICE, 1 ether)),
            _case("frozen_erc20_n1", TRANSFER_ERC20, abi.encode(FIX_TOKEN, FIX_ALICE, 40e18)),
            _case("frozen_migrate_n1", MIGRATE, abi.encode(FIX_NEW_VAULT, tokens))
        ];
        for (uint256 i; i < spends.length; ++i) {
            vm.expectRevert(VexV2.Frozen.selector);
            _exec(spends[i]);
        }
        assertEq(vault.nonce(), 1, "no nonce consumed");
        assertEq(address(vault).balance, 10 ether);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 100e18);
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(address(vault)), 100e18);
        assertEq(FIX_ALICE.balance, 0);
        assertEq(FIX_NEW_VAULT.balance, 0);

        // Deposits still arrive while frozen.
        vm.deal(FIX_ALICE, 1 ether);
        vm.prank(FIX_ALICE);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(vault).balance, 11 ether);

        // Only the main key unfreezes: another registered key with a valid signature is refused.
        FixtureCase memory byNext = _case("unfreeze_by_next_n1", UNFREEZE, "");
        vm.expectRevert(VexV2.WrongKey.selector);
        vault.execute(byNext.kind, byNext.params, pkNext, byNext.sig);

        FixtureCase memory u = _case("unfreeze_n1", UNFREEZE, "");
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(1, UNFREEZE);
        vm.expectEmit(false, false, false, true, address(vault));
        emit Unfrozen();
        _exec(u);
        assertFalse(vault.frozen());
        assertEq(vault.nonce(), 2);
        assertEq(vault.sentinel(), FIX_S1, "Unfreeze keeps the sentinel");

        // The spends refused while frozen were signed for nonce 1, now used: they stay dead.
        for (uint256 i; i < spends.length; ++i) {
            vm.expectRevert(VexV2.InvalidSignature.selector);
            _exec(spends[i]);
        }
        // Spends at the current nonce work again.
        uint256 snap = vm.snapshotState();
        _exec(_case("eth_n2", TRANSFER_ETH, _ethParams(FIX_ALICE, 1 ether)));
        assertEq(FIX_ALICE.balance, 1 ether);
        vm.revertToState(snap);
        _exec(_case("erc20_n2", TRANSFER_ERC20, abi.encode(FIX_TOKEN, FIX_ALICE, 40e18)));
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 40e18);
        assertEq(vault.nonce(), 3);
    }

    /// @dev Settings changes (kinds 2, 4, 5, 6, 10) still work while frozen, and none of them unfreezes.
    function test_frozenAllowsSettings() public {
        _setSentinelAndFreeze();
        _propose(0, hThird); // so CancelRecovery (and the clearing kinds) have a proposal to clear
        FixtureRecoveryKey memory r1 = _fixtureRecoveryKey("rec1");

        string[5] memory names =
            ["rotate_next_n1", "set_recovery_rec1_n1", "set_guardians_n1", "cancel_n1", "set_sentinel_s2_n1"];
        uint8[5] memory kinds = [ROTATE_MAIN, SET_RECOVERY, SET_GUARDIANS, CANCEL_RECOVERY, SET_SENTINEL];
        bytes[5] memory params = [
            abi.encode(hNext),
            abi.encode(r1.pubSeed, r1.root),
            abi.encode(_guardians(G1, G2, G4)),
            bytes(""),
            abi.encode(FIX_S2)
        ];
        for (uint256 i; i < 5; ++i) {
            uint256 snap = vm.snapshotState();
            _exec(_case(names[i], kinds[i], params[i]));
            assertEq(vault.nonce(), 2, names[i]);
            assertTrue(vault.frozen(), string.concat(names[i], ": still frozen"));
            if (i == 0) assertEq(vault.mainKeyHash(), hNext);
            if (i == 1) assertEq(vault.recRoot(), r1.root);
            if (i == 2) assertEq(vault.guardians(2), G4);
            if (i == 4) assertEq(vault.sentinel(), FIX_S2);
            if (i < 4) _assertNoPending(); // kinds 2, 4, 5, 6 clear the proposal as usual
            vm.revertToState(snap);
        }
    }

    /// @dev Review focus: a stolen sentinel freezing a vault whose main key is lost must not lock the owner out.
    /// Recovery proposes and finalizes while frozen, the vault stays frozen, and the NEW main key unfreezes it.
    function test_recoveryWhileFrozenThenNewKeyUnfreezes() public {
        _setSentinelAndFreeze();

        // Guardians can propose while frozen too (checked, then rolled back).
        uint256 snap = vm.snapshotState();
        _approve(G1, hNext);
        _approve(G2, hNext);
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_GUARDIANS);
        vm.revertToState(snap);

        _propose(0, hNext);
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_RECOVERY_KEY);
        vm.warp(T0 + DELAY);
        vm.prank(FIX_S1); // the sentinel freezing again does not block finalize
        vault.freeze();
        vault.finalizeRecovery();
        assertEq(vault.mainKeyHash(), hNext);
        assertTrue(vault.frozen(), "finalize does not unfreeze");
        assertEq(vault.nonce(), 1);

        // The new key cannot spend while frozen either.
        FixtureCase memory spend = _case("frozen_eth_by_next_n1", TRANSFER_ETH, _ethParams(FIX_ALICE, 1 ether));
        vm.expectRevert(VexV2.Frozen.selector);
        _exec(spend);
        // The old main key can no longer unfreeze; the new one can.
        FixtureCase memory old = _case("unfreeze_n1", UNFREEZE, "");
        vm.expectRevert(VexV2.WrongKey.selector);
        _exec(old);
        FixtureCase memory u = _case("unfreeze_by_next_n1", UNFREEZE, "");
        vm.expectEmit(false, false, false, true, address(vault));
        emit Unfrozen();
        _exec(u);
        assertFalse(vault.frozen());
        assertEq(vault.nonce(), 2);

        _exec(_case("eth_by_next_n2", TRANSFER_ETH, _ethParams(FIX_ALICE, 1 ether)));
        assertEq(FIX_ALICE.balance, 1 ether);
        assertEq(address(vault).balance, 9 ether);
    }

    /// @dev Replacing (or disabling) the sentinel while frozen keeps the vault frozen; only Unfreeze ends it.
    function test_replaceSentinelWhileFrozenStaysFrozen() public {
        _setSentinelAndFreeze();

        vm.expectEmit(false, false, false, true, address(vault));
        emit SentinelSet(FIX_S2);
        _exec(_case("set_sentinel_s2_n1", SET_SENTINEL, abi.encode(FIX_S2)));
        assertEq(vault.sentinel(), FIX_S2);
        assertTrue(vault.frozen(), "still frozen after replacing the sentinel");
        _assertFreezeRefused(FIX_S1); // the replaced sentinel lost its power
        vm.prank(FIX_S2);
        vault.freeze();

        FixtureCase memory spend = _case("eth_n2", TRANSFER_ETH, _ethParams(FIX_ALICE, 1 ether));
        vm.expectRevert(VexV2.Frozen.selector);
        _exec(spend);

        _exec(_case("set_sentinel_zero_n2", SET_SENTINEL, abi.encode(address(0))));
        assertEq(vault.sentinel(), address(0));
        assertTrue(vault.frozen(), "still frozen after disabling the sentinel");
        _assertFreezeRefused(FIX_S2);

        _exec(_case("unfreeze_n3", UNFREEZE, ""));
        assertFalse(vault.frozen());
        assertEq(vault.nonce(), 4);
        assertEq(address(vault).balance, 10 ether);
    }

    /// @dev Documented error order of `execute`: kind gate (UnknownKind), then the freeze gate (Frozen), then key and
    /// signature. On a frozen vault a spend reverts Frozen whatever key or signature comes with it; an unknown kind
    /// still reverts UnknownKind; a non-spend kind still gets the key and signature checks.
    function test_frozenErrorPrecedence() public {
        _setSentinelAndFreeze();
        FixtureCase memory c = _case("frozen_eth_n1", TRANSFER_ETH, _ethParams(FIX_ALICE, 1 ether));
        FixtureCase memory byNext = _case("frozen_eth_by_next_n1", TRANSFER_ETH, _ethParams(FIX_ALICE, 1 ether));
        assertTrue(ml.verifyWithContext(pkNext, "VEX_V2", byNext.digest, byNext.sig), "the wrong key's signature itself is valid");

        bytes[4] memory pks = [pkNext, pkUnreg, bytes(""), pkMain];
        bytes[4] memory sigs = [byNext.sig, c.sig, c.sig, _flip(c.sig, 8 * 100)];
        for (uint256 i; i < pks.length; ++i) {
            vm.expectRevert(VexV2.Frozen.selector);
            vault.execute(TRANSFER_ETH, c.params, pks[i], sigs[i]);
        }
        vm.expectRevert(VexV2.Frozen.selector);
        vault.execute(TRANSFER_ERC20, c.params, pkNext, new bytes(SIG_BYTES - 1));
        vm.expectRevert(VexV2.Frozen.selector);
        vault.execute(MIGRATE, c.params, bytes(""), bytes(""));
        // The kind gate comes first.
        vm.expectRevert(abi.encodeWithSelector(VexV2.UnknownKind.selector, uint8(12)));
        vault.execute(12, c.params, pkNext, byNext.sig);
        // Non-spend kinds are not gated by the freeze: the key check applies.
        FixtureCase memory u = _case("unfreeze_by_next_n1", UNFREEZE, "");
        vm.expectRevert(VexV2.WrongKey.selector);
        vault.execute(u.kind, u.params, pkNext, u.sig);
        vm.expectRevert(VexV2.InvalidSignature.selector);
        vault.execute(UNFREEZE, "", pkMain, _flip(c.sig, 8 * 100));
        assertEq(vault.nonce(), 1, "no nonce consumed");
        assertEq(address(vault).balance, 10 ether);
        assertTrue(vault.frozen());
    }

    /// @dev Unfreeze on a vault that is not frozen is a no-op action (nonce consumed, event emitted).
    function test_unfreezeWhenNotFrozen() public {
        FixtureCase memory c = _case("unfreeze_n0", UNFREEZE, "");
        vm.expectEmit(false, false, false, true, address(vault));
        emit Unfrozen();
        _exec(c);
        assertFalse(vault.frozen());
        assertEq(vault.nonce(), 1);
    }

    // ---------------------------------------------------------------- daily key (kind 7, dailySpend)

    address constant ETH = address(0);

    function _addrs(address a) internal pure returns (address[] memory t) {
        t = new address[](1);
        t[0] = a;
    }

    function _addrs(address a, address b) internal pure returns (address[] memory t) {
        t = new address[](2);
        (t[0], t[1]) = (a, b);
    }

    function _addrs(address a, address b, address c) internal pure returns (address[] memory t) {
        t = new address[](3);
        (t[0], t[1], t[2]) = (a, b, c);
    }

    function _nums(uint256 a) internal pure returns (uint256[] memory l) {
        l = new uint256[](1);
        l[0] = a;
    }

    function _nums(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory l) {
        l = new uint256[](3);
        (l[0], l[1], l[2]) = (a, b, c);
    }

    /// @dev Policy A of the fixtures: FIX_D1 may spend 1 ETH, 50 TOKEN and 30 NR_TOKEN per day.
    function _dailyA(address key) internal pure returns (bytes memory) {
        return abi.encode(key, _addrs(ETH, FIX_TOKEN, FIX_NR_TOKEN), _nums(1 ether, 50e18, 30e18));
    }

    /// @dev Eight distinct tokens (the maximum), as the generator builds them: ETH, the three mock tokens and
    /// 0x7101..0x7104; `other` = 0x7201..0x7208. Limits 1..8 ether.
    function _daily8(bool other) internal pure returns (address[] memory t, uint256[] memory l) {
        t = new address[](8);
        l = new uint256[](8);
        for (uint256 i; i < 8; ++i) {
            if (other) t[i] = address(uint160(0x7200 + i + 1));
            else if (i >= 4) t[i] = address(uint160(0x7100 + i - 3));
            l[i] = (i + 1) * 1 ether;
        }
        if (!other) (t[0], t[1], t[2], t[3]) = (ETH, FIX_TOKEN, FIX_NR_TOKEN, FIX_CB_TOKEN);
    }

    /// @dev Installs policy A (nonce 0 -> 1) and funds the vault with 100 of each mock token (ETH: 10 from setUp).
    function _setDailyA() internal {
        _exec(_case("daily_a_n0", SET_DAILY_KEY, _dailyA(FIX_D1)));
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 100e18);
        CallbackERC20(FIX_CB_TOKEN).mint(address(vault), 100e18);
    }

    function _dspend(address key, address token, address to, uint256 amount) internal {
        vm.prank(key);
        vault.dailySpend(token, to, amount);
    }

    function _dspendReverts(address key, address token, address to, uint256 amount, bytes memory err) internal {
        vm.prank(key);
        vm.expectRevert(err);
        vault.dailySpend(token, to, amount);
    }

    function _overLimit(uint256 remaining) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(VexV2.OverLimit.selector, remaining);
    }

    function _noLimit(address token) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(VexV2.NoLimit.selector, token);
    }

    function _bytes4(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _nextDayStart() internal view returns (uint256) {
        return (vm.getBlockTimestamp() / 1 days + 1) * 1 days;
    }

    function _bal(address token, address who) internal view returns (uint256) {
        return token == ETH ? who.balance : MockERC20(token).balanceOf(who);
    }

    function test_setDailyKey() public {
        FixtureCase memory c = _case("daily_a_n0", SET_DAILY_KEY, _dailyA(FIX_D1));
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, SET_DAILY_KEY);
        vm.expectEmit(false, false, false, true, address(vault));
        emit DailyKeySet(FIX_D1);
        _exec(c);
        assertEq(vault.dailyKey(), FIX_D1);
        assertEq(vault.dailyLimit(ETH), 1 ether);
        assertEq(vault.dailyLimit(FIX_TOKEN), 50e18);
        assertEq(vault.dailyLimit(FIX_NR_TOKEN), 30e18);
        assertEq(vault.dailyLimit(FIX_CB_TOKEN), 0);
        address[] memory t = vault.dailyTokens();
        assertEq(t.length, 3);
        assertEq(t[0], ETH);
        assertEq(t[1], FIX_TOKEN);
        assertEq(t[2], FIX_NR_TOKEN);
        assertEq(vault.dailySpent(ETH), 0);
        assertEq(vault.nonce(), 1);
        assertEq(vault.guardianEpoch(), 0, "SetDailyKey does not touch recovery");
        assertEq(address(vault).balance, 10 ether);
    }

    /// @dev Review focus: two spends in one day reach the limit exactly; one wei more is refused. ETH, a standard
    /// ERC-20 and a no-return ERC-20; no nonce consumed; the limit is per token.
    function test_dailySpendUpToLimit() public {
        _setDailyA();
        address[3] memory tokens = [ETH, FIX_TOKEN, FIX_NR_TOKEN];
        uint256[3] memory limits = [uint256(1 ether), 50e18, 30e18];
        for (uint256 i; i < 3; ++i) {
            (address tk, uint256 lim) = (tokens[i], limits[i]);
            uint256 first = lim / 4;
            vm.expectEmit(true, false, false, true, address(vault));
            emit DailySpent(FIX_D1, tk, FIX_ALICE, first);
            _dspend(FIX_D1, tk, FIX_ALICE, first);
            assertEq(vault.dailySpent(tk), first);
            // More than what is left is refused, with what is left.
            _dspendReverts(FIX_D1, tk, FIX_ALICE, lim - first + 1, _overLimit(lim - first));
            _dspend(FIX_D1, tk, FIX_ALICE, lim - first);
            assertEq(vault.dailySpent(tk), lim);
            assertEq(_bal(tk, FIX_ALICE), lim);
            _dspendReverts(FIX_D1, tk, FIX_ALICE, 1, _overLimit(0));
        }
        assertEq(address(vault).balance, 9 ether);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 50e18);
        assertEq(NoReturnERC20(FIX_NR_TOKEN).balanceOf(address(vault)), 70e18);
        assertEq(vault.nonce(), 1, "dailySpend consumes no nonce");
    }

    /// @dev Review focus: the day is block.timestamp / 1 days (UTC). The last second of a day still counts the day's
    /// spends; from the next boundary on the full limit is available again, and only once.
    function test_dailyLimitResetsAtDayBoundary() public {
        _setDailyA();
        uint256 boundary = _nextDayStart();
        assertGt(boundary, T0);
        _dspend(FIX_D1, ETH, FIX_ALICE, 1 ether);
        _dspend(FIX_D1, FIX_TOKEN, FIX_ALICE, 50e18);
        vm.warp(boundary - 1);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _overLimit(0));
        _dspendReverts(FIX_D1, FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));

        vm.warp(boundary);
        assertEq(vault.dailySpent(ETH), 0);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1 ether + 1, _overLimit(1 ether));
        _dspend(FIX_D1, ETH, FIX_ALICE, 1 ether);
        _dspend(FIX_D1, FIX_TOKEN, FIX_ALICE, 50e18);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _overLimit(0));
        _dspendReverts(FIX_D1, FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));
        vm.warp(boundary + 1 days - 1);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _overLimit(0));
        assertEq(FIX_ALICE.balance, 2 ether);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 100e18);
    }

    /// @dev Review focus: whatever the sequence of spends and waits, what leaves per day never exceeds the limit, and
    /// every refusal reports exactly what is left.
    /// forge-config: default.fuzz.runs = 256
    function testFuzz_dailyTotalNeverExceedsLimit(uint64[10] memory amounts, uint32[10] memory gaps) public {
        _setDailyA();
        vm.deal(address(vault), 100 ether);
        // Time is tracked here: the optimizer may reuse one read of block.timestamp across vm.warp calls.
        uint256 ts = T0;
        uint256 day = ts / 1 days;
        uint256 spentToday;
        uint256 total;
        for (uint256 i; i < 10; ++i) {
            ts += bound(gaps[i], 0, 20 hours);
            vm.warp(ts);
            if (ts / 1 days != day) (day, spentToday) = (ts / 1 days, 0);
            uint256 amt = bound(amounts[i], 1, 0.7 ether);
            vm.prank(FIX_D1);
            try vault.dailySpend(ETH, FIX_ALICE, amt) {
                spentToday += amt;
                total += amt;
            } catch (bytes memory e) {
                assertGt(spentToday + amt, 1 ether, "refused although within the limit");
                assertEq(e, _overLimit(1 ether - spentToday));
            }
            assertLe(spentToday, 1 ether);
            assertEq(vault.dailySpent(ETH), spentToday);
        }
        assertEq(FIX_ALICE.balance, total);
    }

    function test_dailySpendTokenWithoutLimit() public {
        _setDailyA();
        address[3] memory others = [FIX_CB_TOKEN, FIX_ALICE, FIX_NEW_VAULT];
        for (uint256 i; i < others.length; ++i) {
            _dspendReverts(FIX_D1, others[i], FIX_ALICE, 1, _noLimit(others[i]));
        }
        assertEq(CallbackERC20(FIX_CB_TOKEN).balanceOf(address(vault)), 100e18);
    }

    function test_dailySpendWrongCaller() public {
        // No daily key by default: nobody, not even address(0), can spend.
        address[4] memory none = [FIX_D1, address(0), FIX_ALICE, address(this)];
        for (uint256 i; i < none.length; ++i) {
            _dspendReverts(none[i], ETH, FIX_ALICE, 1, _bytes4(VexV2.NotDailyKey.selector));
        }
        _setDailyA();
        address[7] memory others = [FIX_D2, FIX_ALICE, G1, FIX_S1, address(vault), address(this), address(0)];
        for (uint256 i; i < others.length; ++i) {
            _dspendReverts(others[i], ETH, FIX_ALICE, 1, _bytes4(VexV2.NotDailyKey.selector));
        }
        assertEq(address(vault).balance, 10 ether);
    }

    function test_dailyKeyDisabled() public {
        _setDailyA();
        _dspend(FIX_D1, ETH, FIX_ALICE, 0.5 ether);
        vm.expectEmit(false, false, false, true, address(vault));
        emit DailyKeySet(address(0));
        _exec(_case("daily_off_n1", SET_DAILY_KEY, abi.encode(address(0), new address[](0), new uint256[](0))));
        assertEq(vault.dailyKey(), address(0));
        assertEq(vault.dailyLimit(ETH), 0);
        assertEq(vault.dailyLimit(FIX_TOKEN), 0);
        assertEq(vault.dailyTokens().length, 0);
        assertEq(vault.dailySpent(ETH), 0);
        address[2] memory callers = [FIX_D1, address(0)];
        for (uint256 i; i < callers.length; ++i) {
            _dspendReverts(callers[i], ETH, FIX_ALICE, 1, _bytes4(VexV2.NotDailyKey.selector));
        }
        assertEq(FIX_ALICE.balance, 0.5 ether);
    }

    /// @dev Review focus: re-setting the SAME key (same or lower limits) keeps today's spent amount; a lower limit
    /// than what was already spent leaves nothing (no underflow).
    function test_resetSameKeyKeepsSpent() public {
        _setDailyA();
        _dspend(FIX_D1, ETH, FIX_ALICE, 0.75 ether);
        _dspend(FIX_D1, FIX_TOKEN, FIX_ALICE, 50e18);
        uint256 snap = vm.snapshotState();

        _exec(_case("daily_a_n1", SET_DAILY_KEY, _dailyA(FIX_D1)));
        assertEq(vault.dailySpent(ETH), 0.75 ether);
        assertEq(vault.dailySpent(FIX_TOKEN), 50e18);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 0.25 ether + 1, _overLimit(0.25 ether));
        _dspendReverts(FIX_D1, FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));
        _dspend(FIX_D1, ETH, FIX_ALICE, 0.25 ether);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _overLimit(0));
        vm.revertToState(snap);

        _exec(_case("daily_lower_n1", SET_DAILY_KEY, abi.encode(FIX_D1, _addrs(ETH), _nums(0.25 ether))));
        assertEq(vault.dailyLimit(ETH), 0.25 ether);
        assertEq(vault.dailySpent(ETH), 0.75 ether);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _overLimit(0));
        vm.warp(_nextDayStart());
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 0.25 ether + 1, _overLimit(0.25 ether));
        _dspend(FIX_D1, ETH, FIX_ALICE, 0.25 ether);
        assertEq(FIX_ALICE.balance, 1 ether);
    }

    /// @dev A NEW key starts at zero; the old key loses its power; switching back to the old key the same day finds
    /// its spent amount still recorded (spent is keyed by the key address).
    function test_newKeyStartsAtZero() public {
        _setDailyA();
        _dspend(FIX_D1, ETH, FIX_ALICE, 1 ether);
        _dspend(FIX_D1, FIX_TOKEN, FIX_ALICE, 20e18);

        vm.expectEmit(false, false, false, true, address(vault));
        emit DailyKeySet(FIX_D2);
        _exec(_case("daily_d2_n1", SET_DAILY_KEY, _dailyA(FIX_D2)));
        assertEq(vault.dailyKey(), FIX_D2);
        assertEq(vault.dailySpent(ETH), 0);
        assertEq(vault.dailySpent(FIX_TOKEN), 0);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _bytes4(VexV2.NotDailyKey.selector));
        _dspend(FIX_D2, ETH, FIX_ALICE, 1 ether);
        _dspendReverts(FIX_D2, ETH, FIX_ALICE, 1, _overLimit(0));

        _exec(_case("daily_a_n2", SET_DAILY_KEY, _dailyA(FIX_D1)));
        assertEq(vault.dailySpent(ETH), 1 ether, "back to D1: its spends of today still count");
        assertEq(vault.dailySpent(FIX_TOKEN), 20e18);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _overLimit(0));
        _dspendReverts(FIX_D2, ETH, FIX_ALICE, 1, _bytes4(VexV2.NotDailyKey.selector));
        _dspendReverts(FIX_D1, FIX_TOKEN, FIX_ALICE, 30e18 + 1, _overLimit(30e18));
        assertEq(FIX_ALICE.balance, 2 ether);
    }

    /// @dev SetDailyKey replaces the limits wholesale: a token the new policy does not name has no limit any more.
    function test_limitsReplacedWholesale() public {
        _setDailyA();
        _dspend(FIX_D1, FIX_TOKEN, FIX_ALICE, 20e18);
        _exec(_case("daily_token_only_n1", SET_DAILY_KEY, abi.encode(FIX_D1, _addrs(FIX_TOKEN), _nums(50e18))));
        assertEq(vault.dailyLimit(ETH), 0);
        assertEq(vault.dailyLimit(FIX_NR_TOKEN), 0);
        assertEq(vault.dailyLimit(FIX_TOKEN), 50e18);
        address[] memory t = vault.dailyTokens();
        assertEq(t.length, 1);
        assertEq(t[0], FIX_TOKEN);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _noLimit(ETH));
        _dspendReverts(FIX_D1, FIX_NR_TOKEN, FIX_ALICE, 1, _noLimit(FIX_NR_TOKEN));
        assertEq(vault.dailySpent(FIX_TOKEN), 20e18);
        _dspendReverts(FIX_D1, FIX_TOKEN, FIX_ALICE, 30e18 + 1, _overLimit(30e18));
        _dspend(FIX_D1, FIX_TOKEN, FIX_ALICE, 30e18);
    }

    function test_dailySpendBadRecipientOrAmount() public {
        _setDailyA();
        address[2] memory tokens = [ETH, FIX_TOKEN];
        for (uint256 i; i < tokens.length; ++i) {
            _dspendReverts(FIX_D1, tokens[i], address(0), 1, _bytes4(VexV2.BadRecipient.selector));
            _dspendReverts(FIX_D1, tokens[i], address(vault), 1, _bytes4(VexV2.BadRecipient.selector));
            _dspendReverts(FIX_D1, tokens[i], FIX_ALICE, 0, _bytes4(VexV2.BadPolicy.selector));
            assertEq(vault.dailySpent(tokens[i]), 0);
        }
        assertEq(address(vault).balance, 10 ether);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 100e18);
    }

    /// @dev A failed transfer reverts the whole call: nothing is recorded as spent. A limit set for an address
    /// without code (misconfigured token) never pays out.
    function test_dailySpendFailedTransferRecordsNothing() public {
        _setDailyA();
        _dspendReverts(FIX_D1, ETH, FIX_REJECT, 1 ether, _bytes4(VexV2.TransferFailed.selector));
        assertEq(vault.dailySpent(ETH), 0);
        vm.deal(address(vault), 0.5 ether);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1 ether, _bytes4(VexV2.TransferFailed.selector));
        assertEq(vault.dailySpent(ETH), 0);
        // ERC-20 balance too low: the token reverts.
        _dspend(FIX_D1, FIX_NR_TOKEN, FIX_ALICE, 30e18);
        vm.warp(_nextDayStart());
        vm.prank(address(vault));
        NoReturnERC20(FIX_NR_TOKEN).transfer(FIX_ALICE, 60e18); // leaves the vault 10
        _dspendReverts(FIX_D1, FIX_NR_TOKEN, FIX_ALICE, 11e18, _bytes4(VexV2.TransferFailed.selector));
        assertEq(vault.dailySpent(FIX_NR_TOKEN), 0);
    }

    function test_dailySpendNoCodeTokenReverts() public {
        _exec(_case("daily_nocode_n0", SET_DAILY_KEY, abi.encode(FIX_D1, _addrs(FIX_NOCODE), _nums(1 ether))));
        assertEq(vault.dailyLimit(FIX_NOCODE), 1 ether);
        _dspendReverts(FIX_D1, FIX_NOCODE, FIX_ALICE, 1, _bytes4(VexV2.TransferFailed.selector));
        assertEq(vault.dailySpent(FIX_NOCODE), 0);
    }

    /// @dev Review focus: a frozen vault refuses dailySpend (before the caller check, as execute refuses spends
    /// before the key check), records nothing; SetDailyKey still works while frozen; Unfreeze restores spending.
    function test_dailySpendFrozen() public {
        _setDailyA();
        _exec(_case("set_sentinel_n1", SET_SENTINEL, abi.encode(FIX_S1)));
        vm.prank(FIX_S1);
        vault.freeze();
        address[3] memory tokens = [ETH, FIX_TOKEN, FIX_NR_TOKEN];
        for (uint256 i; i < tokens.length; ++i) {
            _dspendReverts(FIX_D1, tokens[i], FIX_ALICE, 1, _bytes4(VexV2.Frozen.selector));
            _dspendReverts(FIX_ALICE, tokens[i], FIX_ALICE, 1, _bytes4(VexV2.Frozen.selector));
            assertEq(vault.dailySpent(tokens[i]), 0);
        }
        assertEq(address(vault).balance, 10 ether);

        _exec(_case("unfreeze_n2", UNFREEZE, ""));
        _dspend(FIX_D1, ETH, FIX_ALICE, 1 ether);
        assertEq(FIX_ALICE.balance, 1 ether);
    }

    function test_setDailyKeyWhileFrozen() public {
        _setSentinelAndFreeze();
        _exec(_case("daily_a_n1", SET_DAILY_KEY, _dailyA(FIX_D1)));
        assertEq(vault.dailyKey(), FIX_D1);
        assertTrue(vault.frozen(), "SetDailyKey does not unfreeze");
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _bytes4(VexV2.Frozen.selector));
    }

    /// @dev Review focus: a daily key that is a contract re-entering dailySpend from its ETH receive hook or a
    /// token's transfer callback cannot exceed the limit: the spent amount is recorded before the transfer.
    function test_dailyReentrancyCannotExceedLimit() public {
        _exec(
            _case(
                "daily_reenter_n0",
                SET_DAILY_KEY,
                abi.encode(FIX_DAILY_REENTER, _addrs(ETH, FIX_CB_TOKEN), _twoNums(1 ether, 50e18))
            )
        );
        CallbackERC20(FIX_CB_TOKEN).mint(address(vault), 100e18);
        ReentrantDailyKey r = ReentrantDailyKey(payable(FIX_DAILY_REENTER));
        address[2] memory tokens = [ETH, FIX_CB_TOKEN];
        uint256[2] memory limits = [uint256(1 ether), 50e18];
        for (uint256 i; i < 2; ++i) {
            (address tk, uint256 lim) = (tokens[i], limits[i]);
            uint256 snap = vm.snapshotState();
            // Outer 60%, re-entry 60%: refused with the 40% that is left.
            uint256 part = lim * 6 / 10;
            r.arm(vault, tk, part);
            r.spend(tk, part);
            assertTrue(r.attempted());
            assertFalse(r.reentrySucceeded());
            assertEq(r.reentryError(), _overLimit(lim - part));
            assertEq(vault.dailySpent(tk), part);
            assertEq(_bal(tk, FIX_DAILY_REENTER), part);
            vm.revertToState(snap);

            // Outer 60%, re-entry exactly the 40% left: allowed, and the limit is then used up.
            r.arm(vault, tk, lim - part);
            r.spend(tk, part);
            assertTrue(r.reentrySucceeded());
            assertEq(vault.dailySpent(tk), lim);
            assertEq(_bal(tk, FIX_DAILY_REENTER), lim);
            _dspendReverts(FIX_DAILY_REENTER, tk, FIX_ALICE, 1, _overLimit(0));
            vm.revertToState(snap);
        }
    }

    function _twoNums(uint256 a, uint256 b) internal pure returns (uint256[] memory l) {
        l = new uint256[](2);
        (l[0], l[1]) = (a, b);
    }

    /// @dev Duplicate tokens, length mismatch, more than 8 tokens, a zero limit, or limits for a disabled key: refused
    /// as BadPolicy (validly signed; the whole call reverts, no nonce consumed).
    function test_setDailyKeyBadPolicy() public {
        (address[] memory t8, uint256[] memory l8) = _daily8(false);
        address[] memory t9 = new address[](9);
        uint256[] memory l9 = new uint256[](9);
        for (uint256 i; i < 8; ++i) (t9[i], l9[i]) = (t8[i], l8[i]);
        (t9[8], l9[8]) = (FIX_ALICE, 1 ether);
        address[] memory two = _addrs(ETH, FIX_TOKEN);

        string[7] memory names = [
            "daily_bad_dup_n0",
            "daily_bad_dup_eth_n0",
            "daily_bad_len_short_n0",
            "daily_bad_len_long_n0",
            "daily_bad_9_n0",
            "daily_bad_zero_limit_n0",
            "daily_bad_off_with_tokens_n0"
        ];
        bytes[7] memory params = [
            abi.encode(FIX_D1, _addrs(FIX_TOKEN, ETH, FIX_TOKEN), _nums(1 ether, 1 ether, 1 ether)),
            abi.encode(FIX_D1, new address[](2), _twoNums(1 ether, 1 ether)),
            abi.encode(FIX_D1, two, _nums(1 ether)),
            abi.encode(FIX_D1, _addrs(ETH), _twoNums(1 ether, 1 ether)),
            abi.encode(FIX_D1, t9, l9),
            abi.encode(FIX_D1, two, _twoNums(1 ether, 0)),
            abi.encode(address(0), _addrs(ETH), _nums(1 ether))
        ];
        for (uint256 i; i < names.length; ++i) {
            FixtureCase memory c = _case(names[i], SET_DAILY_KEY, params[i]);
            vm.expectRevert(VexV2.BadPolicy.selector);
            _exec(c);
        }
        _assertUntouched();
        assertEq(vault.dailyKey(), address(0));
        assertEq(vault.dailyTokens().length, 0);
    }

    /// @dev Eight tokens is the maximum and is accepted; a replacement by eight other tokens clears all eight.
    function test_setDailyKeyEightTokens() public {
        (address[] memory t, uint256[] memory l) = _daily8(false);
        _exec(_case("daily_8_n0", SET_DAILY_KEY, abi.encode(FIX_D1, t, l)));
        for (uint256 i; i < 8; ++i) {
            assertEq(vault.dailyLimit(t[i]), l[i]);
        }
        assertEq(vault.dailyTokens().length, 8);
        (address[] memory t2, uint256[] memory l2) = _daily8(true);
        _exec(_case("daily_8_other_n1", SET_DAILY_KEY, abi.encode(FIX_D2, t2, l2)));
        for (uint256 i; i < 8; ++i) {
            assertEq(vault.dailyLimit(t[i]), 0);
            assertEq(vault.dailyLimit(t2[i]), l2[i]);
        }
        address[] memory now_ = vault.dailyTokens();
        assertEq(now_.length, 8);
        for (uint256 i; i < 8; ++i) {
            assertEq(now_[i], t2[i]);
        }
    }

    /// @dev Review fix (Task 2): D1 -> disabled (0, [], []) -> D1 again the same day finds D1's spends still counted.
    function test_dailyDisableThenSameKeyKeepsSpent() public {
        _setDailyA();
        _dspend(FIX_D1, ETH, FIX_ALICE, 0.75 ether);
        _dspend(FIX_D1, FIX_TOKEN, FIX_ALICE, 20e18);
        _exec(_case("daily_off_n1", SET_DAILY_KEY, abi.encode(address(0), new address[](0), new uint256[](0))));
        assertEq(vault.dailySpent(ETH), 0, "no key, nothing spent");
        _exec(_case("daily_a_n2", SET_DAILY_KEY, _dailyA(FIX_D1)));
        assertEq(vault.dailySpent(ETH), 0.75 ether);
        assertEq(vault.dailySpent(FIX_TOKEN), 20e18);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 0.25 ether + 1, _overLimit(0.25 ether));
        _dspend(FIX_D1, ETH, FIX_ALICE, 0.25 ether);
        _dspendReverts(FIX_D1, ETH, FIX_ALICE, 1, _overLimit(0));
        assertEq(FIX_ALICE.balance, 1 ether);
    }

    /// @dev Review fix (Task 2): the vault itself as the daily key is a dead role (the vault never calls dailySpend):
    /// refused as BadPolicy. (The vault as an agent: test_setAgentBadPolicy.)
    function test_setDailyKeyToVaultRefused() public {
        FixtureCase memory c =
            _case("daily_bad_self_n0", SET_DAILY_KEY, abi.encode(address(vault), _addrs(ETH), _nums(1 ether)));
        vm.expectRevert(VexV2.BadPolicy.selector);
        _exec(c);
        _assertUntouched();
        assertEq(vault.dailyKey(), address(0));
    }

    // ---------------------------------------------------------------- agents (kinds 8-9, agentSpend)

    uint64 constant EXP = uint64(T0 + 30 days);

    /// @dev Policy AGENT_A of the fixtures: FIX_A1 may send 50 TOKEN per day to ALICE or BOB until EXP.
    function _agentA() internal pure returns (bytes memory) {
        return abi.encode(FIX_A1, FIX_TOKEN, _addrs(FIX_ALICE, FIX_BOB), uint256(50e18), EXP);
    }

    /// @dev Policy AGENT_ETH: FIX_A2 may send 1 ETH per day to ALICE until EXP.
    function _agentEth() internal pure returns (bytes memory) {
        return abi.encode(FIX_A2, ETH, _addrs(FIX_ALICE), uint256(1 ether), EXP);
    }

    function _slot(uint256 i) internal pure returns (address) {
        return address(uint160(0xA910 + i));
    }

    /// @dev SLOT(i): agent 0xa910 + i may send (i + 1) TOKEN per day to ALICE until EXP.
    function _slotPolicy(uint256 i) internal pure returns (bytes memory) {
        return abi.encode(_slot(i), FIX_TOKEN, _addrs(FIX_ALICE), (i + 1) * 1 ether, EXP);
    }

    /// @dev Recipient lists R8 (0x..ac01-ac08) and R8_OTHER (0x..ad01-ad08) of the generator.
    function _r8(bool other) internal pure returns (address[] memory r) {
        r = new address[](8);
        for (uint256 i; i < 8; ++i) {
            r[i] = address(uint160((other ? 0xAD00 : 0xAC00) + i + 1));
        }
    }

    /// @dev Installs AGENT_A (nonce 0 -> 1) and funds the vault with 100 TOKEN (ETH: 10 from setUp).
    function _setAgentA() internal {
        _exec(_case("agent_a_n0", SET_AGENT, _agentA()));
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
    }

    function _aspend(address agent, address token, address to, uint256 amount) internal {
        vm.prank(agent);
        vault.agentSpend(token, to, amount);
    }

    function _aspendReverts(address agent, address token, address to, uint256 amount, bytes memory err) internal {
        vm.prank(agent);
        vm.expectRevert(err);
        vault.agentSpend(token, to, amount);
    }

    function _assertPolicy(address agent, address token, uint256 limit, uint64 expiry, address[] memory r)
        internal
        view
    {
        (address t, uint256 l, uint64 e, address[] memory rr) = vault.agentPolicy(agent);
        assertEq(t, token, "policy token");
        assertEq(l, limit, "policy limit");
        assertEq(e, expiry, "policy expiry");
        assertEq(rr, r, "policy recipients");
    }

    function _assertAgents(address[] memory expected) internal view {
        assertEq(vault.agents(), expected, "agents()");
    }

    function test_setAgent() public {
        FixtureCase memory c = _case("agent_a_n0", SET_AGENT, _agentA());
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(0, SET_AGENT);
        vm.expectEmit(false, false, false, true, address(vault));
        emit AgentSet(FIX_A1, FIX_TOKEN, 50e18, EXP);
        _exec(c);
        _assertPolicy(FIX_A1, FIX_TOKEN, 50e18, EXP, _addrs(FIX_ALICE, FIX_BOB));
        _assertAgents(_addrs(FIX_A1));
        assertEq(vault.agentSpent(FIX_A1), 0);
        assertEq(vault.nonce(), 1);
        assertEq(vault.guardianEpoch(), 0, "SetAgent does not touch recovery");
        assertEq(vault.dailyKey(), address(0), "SetAgent does not touch the daily key");
        assertEq(address(vault).balance, 10 ether);
        // Anyone else has no policy.
        _assertPolicy(FIX_A2, address(0), 0, 0, new address[](0));
        assertEq(vault.agentSpent(FIX_A2), 0);
    }

    /// @dev Review focus: two spends in one day reach the agent's limit exactly; one wei more is refused. ERC-20
    /// agent and ETH agent, each with its own counter; no nonce consumed.
    function test_agentSpendUpToLimit() public {
        _setAgentA();
        _exec(_case("agent_eth_n1", SET_AGENT, _agentEth()));
        _assertAgents(_addrs(FIX_A1, FIX_A2));
        address[2] memory agents = [FIX_A1, FIX_A2];
        address[2] memory tokens = [FIX_TOKEN, ETH];
        address[2] memory second = [FIX_BOB, FIX_ALICE];
        uint256[2] memory limits = [uint256(50e18), 1 ether];
        for (uint256 i; i < 2; ++i) {
            (address ag, address tk, uint256 lim) = (agents[i], tokens[i], limits[i]);
            uint256 first = lim / 4;
            vm.expectEmit(true, false, false, true, address(vault));
            emit AgentSpent(ag, tk, FIX_ALICE, first);
            _aspend(ag, tk, FIX_ALICE, first);
            assertEq(vault.agentSpent(ag), first);
            _aspendReverts(ag, tk, second[i], lim - first + 1, _overLimit(lim - first));
            _aspend(ag, tk, second[i], lim - first);
            assertEq(vault.agentSpent(ag), lim);
            _aspendReverts(ag, tk, FIX_ALICE, 1, _overLimit(0));
        }
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 12.5e18);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_BOB), 37.5e18);
        assertEq(FIX_ALICE.balance, 1 ether);
        assertEq(address(vault).balance, 9 ether);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 50e18);
        assertEq(vault.nonce(), 2, "agentSpend consumes no nonce");
    }

    /// @dev Review focus: an agent cannot spend any token but its own (ETH included).
    function test_agentWrongToken() public {
        _setAgentA();
        CallbackERC20(FIX_CB_TOKEN).mint(address(vault), 100e18);
        address[4] memory others = [ETH, FIX_NR_TOKEN, FIX_CB_TOKEN, FIX_NOCODE];
        for (uint256 i; i < others.length; ++i) {
            _aspendReverts(FIX_A1, others[i], FIX_ALICE, 1, _bytes4(VexV2.WrongToken.selector));
        }
        // The ETH agent cannot spend TOKEN either.
        _exec(_case("agent_eth_n1", SET_AGENT, _agentEth()));
        _aspendReverts(FIX_A2, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.WrongToken.selector));
        assertEq(vault.agentSpent(FIX_A1), 0);
        assertEq(vault.agentSpent(FIX_A2), 0);
        assertEq(address(vault).balance, 10 ether);
        assertEq(CallbackERC20(FIX_CB_TOKEN).balanceOf(address(vault)), 100e18);
    }

    /// @dev Review focus: an agent cannot pay anyone outside its recipient list; zero / the vault as recipient and a
    /// zero amount are refused as for the daily key.
    function test_agentRecipientNotAllowed() public {
        _setAgentA();
        address[6] memory outsiders = [FIX_CAROL, G1, FIX_A1, FIX_D1, FIX_S1, address(this)];
        for (uint256 i; i < outsiders.length; ++i) {
            _aspendReverts(FIX_A1, FIX_TOKEN, outsiders[i], 1, _bytes4(VexV2.RecipientNotAllowed.selector));
        }
        _aspendReverts(FIX_A1, FIX_TOKEN, address(0), 1, _bytes4(VexV2.BadRecipient.selector));
        _aspendReverts(FIX_A1, FIX_TOKEN, address(vault), 1, _bytes4(VexV2.BadRecipient.selector));
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 0, _bytes4(VexV2.BadPolicy.selector));
        assertEq(vault.agentSpent(FIX_A1), 0);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 100e18);
    }

    /// @dev Review focus: block.timestamp < expiry to spend. At expiry and after: AgentExpired. An expired agent keeps
    /// its place (and its listing) until the main key revokes it.
    function test_agentExpiry() public {
        _setAgentA();
        vm.warp(EXP - 1);
        _aspend(FIX_A1, FIX_TOKEN, FIX_ALICE, 1e18);
        vm.warp(EXP);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.AgentExpired.selector));
        vm.warp(uint256(EXP) + 365 days);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.AgentExpired.selector));
        _assertAgents(_addrs(FIX_A1));
        _assertPolicy(FIX_A1, FIX_TOKEN, 50e18, EXP, _addrs(FIX_ALICE, FIX_BOB));
        _exec(_case("revoke_a1_n1", REVOKE_AGENT, abi.encode(FIX_A1)));
        assertEq(vault.agents().length, 0);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 1e18);
    }

    /// @dev The earliest expiry SetAgent accepts is block.timestamp + 1: the agent can spend in that block only.
    function test_agentMinimalExpiry() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        _exec(
            _case(
                "agent_min_exp_n0",
                SET_AGENT,
                abi.encode(FIX_A1, FIX_TOKEN, _addrs(FIX_ALICE), uint256(50e18), uint64(T0 + 1))
            )
        );
        _aspend(FIX_A1, FIX_TOKEN, FIX_ALICE, 1e18);
        vm.warp(T0 + 1);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.AgentExpired.selector));
    }

    /// @dev Review focus: after RevokeAgent the agent is gone: NotAgent, removed from agents(), empty policy.
    /// Revoking an address that is not an agent (never set, or already revoked) is refused as NotAgent.
    function test_agentRevoked() public {
        _setAgentA();
        _aspend(FIX_A1, FIX_TOKEN, FIX_ALICE, 10e18);
        FixtureCase memory c = _case("revoke_a1_n1", REVOKE_AGENT, abi.encode(FIX_A1));
        vm.expectEmit(true, false, false, true, address(vault));
        emit Executed(1, REVOKE_AGENT);
        vm.expectEmit(false, false, false, true, address(vault));
        emit AgentRevoked(FIX_A1);
        _exec(c);
        assertEq(vault.agents().length, 0);
        _assertPolicy(FIX_A1, address(0), 0, 0, new address[](0));
        assertEq(vault.agentSpent(FIX_A1), 0, "no policy, nothing to report");
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.NotAgent.selector));
        _aspendReverts(FIX_A1, ETH, FIX_ALICE, 1, _bytes4(VexV2.NotAgent.selector));

        FixtureCase memory again = _case("revoke_a1_n2", REVOKE_AGENT, abi.encode(FIX_A1));
        vm.expectRevert(VexV2.NotAgent.selector);
        _exec(again);
        assertEq(vault.nonce(), 2);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 10e18);
    }

    function test_revokeNonAgentReverts() public {
        FixtureCase memory c = _case("revoke_a1_n0", REVOKE_AGENT, abi.encode(FIX_A1));
        vm.expectRevert(VexV2.NotAgent.selector);
        _exec(c);
        _assertUntouched();
    }

    function test_agentSpendWrongCaller() public {
        // No agents by default: nobody, not even address(0), can spend.
        address[4] memory none = [FIX_A1, address(0), FIX_ALICE, address(this)];
        for (uint256 i; i < none.length; ++i) {
            _aspendReverts(none[i], ETH, FIX_ALICE, 1, _bytes4(VexV2.NotAgent.selector));
            _aspendReverts(none[i], FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.NotAgent.selector));
        }
        _setAgentA();
        _setDailyA_n1();
        address[8] memory others = [FIX_A2, FIX_ALICE, G1, FIX_S1, FIX_D1, address(vault), address(this), address(0)];
        for (uint256 i; i < others.length; ++i) {
            _aspendReverts(others[i], FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.NotAgent.selector));
        }
        // ...and the agent is not the daily key.
        _dspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.NotDailyKey.selector));
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 100e18);
    }

    function _setDailyA_n1() internal {
        _exec(_case("daily_a_n1", SET_DAILY_KEY, _dailyA(FIX_D1)));
    }

    /// @dev Review focus: the agent's day is block.timestamp / 1 days, as for the daily key.
    function test_agentLimitResetsAtDayBoundary() public {
        _setAgentA();
        uint256 boundary = _nextDayStart();
        _aspend(FIX_A1, FIX_TOKEN, FIX_ALICE, 50e18);
        vm.warp(boundary - 1);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));
        vm.warp(boundary);
        assertEq(vault.agentSpent(FIX_A1), 0);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_BOB, 50e18 + 1, _overLimit(50e18));
        _aspend(FIX_A1, FIX_TOKEN, FIX_BOB, 50e18);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));
        vm.warp(boundary + 1 days - 1);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 50e18);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_BOB), 50e18);
    }

    /// @dev Review focus: re-setting the SAME agent (same policy, lower limit, or after a revoke) keeps today's
    /// spent amount; a lower limit than what was already spent leaves nothing (no underflow).
    function test_resetSameAgentKeepsSpent() public {
        _setAgentA();
        _aspend(FIX_A1, FIX_TOKEN, FIX_ALICE, 30e18);
        uint256 snap = vm.snapshotState();

        vm.expectEmit(false, false, false, true, address(vault));
        emit AgentSet(FIX_A1, FIX_TOKEN, 50e18, EXP);
        _exec(_case("agent_a_n1", SET_AGENT, _agentA()));
        _assertAgents(_addrs(FIX_A1)); // listed once
        assertEq(vault.agentSpent(FIX_A1), 30e18);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 20e18 + 1, _overLimit(20e18));
        _aspend(FIX_A1, FIX_TOKEN, FIX_BOB, 20e18);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));
        vm.revertToState(snap);

        _exec(
            _case(
                "agent_a_low_n1",
                SET_AGENT,
                abi.encode(FIX_A1, FIX_TOKEN, _addrs(FIX_ALICE, FIX_BOB), uint256(10e18), EXP)
            )
        );
        assertEq(vault.agentSpent(FIX_A1), 30e18);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));
        vm.warp(_nextDayStart());
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 10e18 + 1, _overLimit(10e18));
        _aspend(FIX_A1, FIX_TOKEN, FIX_ALICE, 10e18);
        vm.revertToState(snap);

        // Revoke, then set again the same day: the spends of today still count.
        _exec(_case("revoke_a1_n1", REVOKE_AGENT, abi.encode(FIX_A1)));
        _exec(_case("agent_a_n2", SET_AGENT, _agentA()));
        assertEq(vault.agentSpent(FIX_A1), 30e18);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 20e18 + 1, _overLimit(20e18));
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 30e18);
    }

    /// @dev Re-setting an agent replaces its policy wholesale: old recipients are gone (no stale entries); a token
    /// change leaves each token's counter where it was (spent is kept per agent, token and day), so switching back
    /// the same day finds the earlier spends still counted.
    function test_resetAgentReplacesPolicyWholesale() public {
        _setAgentA();
        _aspend(FIX_A1, FIX_TOKEN, FIX_ALICE, 30e18);
        uint256 snap = vm.snapshotState();

        _exec(
            _case("agent_a_carol_n1", SET_AGENT, abi.encode(FIX_A1, FIX_TOKEN, _addrs(FIX_CAROL), uint256(50e18), EXP))
        );
        _assertPolicy(FIX_A1, FIX_TOKEN, 50e18, EXP, _addrs(FIX_CAROL));
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.RecipientNotAllowed.selector));
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_BOB, 1, _bytes4(VexV2.RecipientNotAllowed.selector));
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_CAROL, 20e18 + 1, _overLimit(20e18));
        _aspend(FIX_A1, FIX_TOKEN, FIX_CAROL, 20e18);
        vm.revertToState(snap);

        _exec(_case("agent_a_as_eth_n1", SET_AGENT, abi.encode(FIX_A1, ETH, _addrs(FIX_ALICE), uint256(1 ether), EXP)));
        _assertPolicy(FIX_A1, ETH, 1 ether, EXP, _addrs(FIX_ALICE));
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.WrongToken.selector));
        _aspendReverts(FIX_A1, ETH, FIX_BOB, 1, _bytes4(VexV2.RecipientNotAllowed.selector));
        assertEq(vault.agentSpent(FIX_A1), 0, "ETH counter of A1");
        _aspend(FIX_A1, ETH, FIX_ALICE, 1 ether);
        _aspendReverts(FIX_A1, ETH, FIX_ALICE, 1, _overLimit(0));
        // Back to TOKEN the same day: the 30 TOKEN spent earlier still count.
        _exec(_case("agent_a_n2", SET_AGENT, _agentA()));
        assertEq(vault.agentSpent(FIX_A1), 30e18);
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 20e18 + 1, _overLimit(20e18));
        _assertAgents(_addrs(FIX_A1));
        assertEq(FIX_ALICE.balance, 1 ether);
    }

    /// @dev At most 8 agents: the ninth is refused (TooManyAgents) until a revoke frees a place (swap-and-pop);
    /// re-setting an agent already listed is allowed while full. Each agent has its own counter.
    function test_tooManyAgents() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        address[] memory list = new address[](8);
        for (uint256 i; i < 8; ++i) {
            _exec(_case(string.concat("agent_slot", vm.toString(i), "_n", vm.toString(i)), SET_AGENT, _slotPolicy(i)));
            list[i] = _slot(i);
        }
        _assertAgents(list);

        FixtureCase memory ninth = _case("agent_slot8_n8", SET_AGENT, _slotPolicy(8));
        vm.expectRevert(VexV2.TooManyAgents.selector);
        _exec(ninth);
        assertEq(vault.nonce(), 8);

        uint256 snap = vm.snapshotState();
        _exec(
            _case("agent_slot0_again_n8", SET_AGENT, abi.encode(_slot(0), ETH, _addrs(FIX_BOB), uint256(1 ether), EXP))
        );
        _assertAgents(list);
        _assertPolicy(_slot(0), ETH, 1 ether, EXP, _addrs(FIX_BOB));
        vm.revertToState(snap);

        vm.expectEmit(false, false, false, true, address(vault));
        emit AgentRevoked(_slot(3));
        _exec(_case("revoke_slot3_n8", REVOKE_AGENT, abi.encode(_slot(3))));
        address[] memory after_ = new address[](7);
        for (uint256 i; i < 7; ++i) {
            after_[i] = list[i];
        }
        after_[3] = _slot(7); // the last one moved into the freed place
        _assertAgents(after_);
        _aspendReverts(_slot(3), FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.NotAgent.selector));

        _exec(_case("agent_slot8_n9", SET_AGENT, _slotPolicy(8)));
        assertEq(vault.agents().length, 8);
        assertEq(vault.agents()[7], _slot(8));
        // Independent counters: each listed agent spends its own full limit.
        uint256 total;
        for (uint256 i; i < 9; ++i) {
            if (i == 3) continue;
            _aspend(_slot(i), FIX_TOKEN, FIX_ALICE, (i + 1) * 1 ether);
            _aspendReverts(_slot(i), FIX_TOKEN, FIX_ALICE, 1, _overLimit(0));
            total += (i + 1) * 1 ether;
        }
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), total);
    }

    /// @dev expiry <= now (or 0), no / zero / duplicate / > 8 recipients, the vault as recipient, a zero limit, a zero
    /// agent or the vault itself as agent (a dead role): refused as BadPolicy (validly signed; no nonce consumed).
    function test_setAgentBadPolicy() public {
        address[] memory r9 = new address[](9);
        address[] memory r8 = _r8(false);
        for (uint256 i; i < 8; ++i) {
            r9[i] = r8[i];
        }
        r9[8] = FIX_ALICE;
        address[] memory alice = _addrs(FIX_ALICE);
        string[11] memory names = [
            "agent_bad_exp_now_n0",
            "agent_bad_exp_past_n0",
            "agent_bad_exp_zero_n0",
            "agent_bad_zero_rcpt_n0",
            "agent_bad_vault_rcpt_n0",
            "agent_bad_dup_rcpt_n0",
            "agent_bad_no_rcpt_n0",
            "agent_bad_9_rcpt_n0",
            "agent_bad_zero_limit_n0",
            "agent_bad_zero_agent_n0",
            "agent_bad_self_agent_n0"
        ];
        bytes[11] memory params = [
            abi.encode(FIX_A1, FIX_TOKEN, alice, uint256(1 ether), uint64(T0)),
            abi.encode(FIX_A1, FIX_TOKEN, alice, uint256(1 ether), uint64(T0 - 1)),
            abi.encode(FIX_A1, FIX_TOKEN, alice, uint256(1 ether), uint64(0)),
            abi.encode(FIX_A1, FIX_TOKEN, _addrs(FIX_ALICE, address(0)), uint256(1 ether), EXP),
            abi.encode(FIX_A1, FIX_TOKEN, _addrs(FIX_ALICE, address(vault)), uint256(1 ether), EXP),
            abi.encode(FIX_A1, FIX_TOKEN, _addrs(FIX_ALICE, FIX_BOB, FIX_ALICE), uint256(1 ether), EXP),
            abi.encode(FIX_A1, FIX_TOKEN, new address[](0), uint256(1 ether), EXP),
            abi.encode(FIX_A1, FIX_TOKEN, r9, uint256(1 ether), EXP),
            abi.encode(FIX_A1, FIX_TOKEN, alice, uint256(0), EXP),
            abi.encode(address(0), FIX_TOKEN, alice, uint256(1 ether), EXP),
            abi.encode(address(vault), FIX_TOKEN, alice, uint256(1 ether), EXP)
        ];
        for (uint256 i; i < names.length; ++i) {
            FixtureCase memory c = _case(names[i], SET_AGENT, params[i]);
            vm.expectRevert(VexV2.BadPolicy.selector);
            _exec(c);
        }
        _assertUntouched();
        assertEq(vault.agents().length, 0);
    }

    /// @dev Eight recipients is the maximum and is accepted; a replacement by eight others clears all eight.
    function test_setAgentEightRecipients() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        address[] memory r = _r8(false);
        address[] memory o = _r8(true);
        _exec(_case("agent_8r_n0", SET_AGENT, abi.encode(FIX_A1, FIX_TOKEN, r, uint256(50e18), EXP)));
        _assertPolicy(FIX_A1, FIX_TOKEN, 50e18, EXP, r);
        for (uint256 i; i < 8; ++i) {
            _aspend(FIX_A1, FIX_TOKEN, r[i], 1e18);
        }
        _exec(_case("agent_8r_other_n1", SET_AGENT, abi.encode(FIX_A1, FIX_TOKEN, o, uint256(50e18), EXP)));
        _assertPolicy(FIX_A1, FIX_TOKEN, 50e18, EXP, o);
        for (uint256 i; i < 8; ++i) {
            _aspendReverts(FIX_A1, FIX_TOKEN, r[i], 1, _bytes4(VexV2.RecipientNotAllowed.selector));
            _aspend(FIX_A1, FIX_TOKEN, o[i], 1e18);
        }
        assertEq(vault.agentSpent(FIX_A1), 16e18);
    }

    /// @dev Review focus: a frozen vault refuses agentSpend (before the caller check, as for dailySpend) and records
    /// nothing; SetAgent and RevokeAgent work while frozen and do not unfreeze; Unfreeze restores spending.
    function test_agentSpendFrozen() public {
        _setAgentA();
        _exec(_case("set_sentinel_n1", SET_SENTINEL, abi.encode(FIX_S1)));
        vm.prank(FIX_S1);
        vault.freeze();
        _aspendReverts(FIX_A1, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.Frozen.selector));
        _aspendReverts(FIX_ALICE, FIX_TOKEN, FIX_ALICE, 1, _bytes4(VexV2.Frozen.selector));
        _aspendReverts(FIX_A1, ETH, FIX_CAROL, 0, _bytes4(VexV2.Frozen.selector));
        assertEq(vault.agentSpent(FIX_A1), 0);

        uint256 snap = vm.snapshotState();
        _exec(_case("revoke_a1_n2", REVOKE_AGENT, abi.encode(FIX_A1)));
        assertEq(vault.agents().length, 0);
        assertTrue(vault.frozen(), "RevokeAgent does not unfreeze");
        vm.revertToState(snap);

        _exec(_case("agent_eth_n2", SET_AGENT, _agentEth()));
        assertTrue(vault.frozen(), "SetAgent does not unfreeze");
        _aspendReverts(FIX_A2, ETH, FIX_ALICE, 1, _bytes4(VexV2.Frozen.selector));
        assertEq(address(vault).balance, 10 ether);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(address(vault)), 100e18);

        _exec(_case("unfreeze_n3", UNFREEZE, ""));
        _aspend(FIX_A1, FIX_TOKEN, FIX_ALICE, 50e18);
        _aspend(FIX_A2, ETH, FIX_ALICE, 1 ether);
        assertEq(FIX_ALICE.balance, 1 ether);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 50e18);
    }

    /// @dev A failed transfer reverts the whole call: nothing is recorded as spent.
    function test_agentSpendFailedTransferRecordsNothing() public {
        _exec(_case("agent_eth_n0", SET_AGENT, _agentEth()));
        vm.deal(address(vault), 0.5 ether);
        _aspendReverts(FIX_A2, ETH, FIX_ALICE, 1 ether, _bytes4(VexV2.TransferFailed.selector));
        assertEq(vault.agentSpent(FIX_A2), 0);
        _aspend(FIX_A2, ETH, FIX_ALICE, 0.5 ether);
        assertEq(vault.agentSpent(FIX_A2), 0.5 ether);
    }

    /// @dev Review focus: an agent contract re-entering agentSpend from its ETH receive hook or a token's transfer
    /// callback cannot exceed the limit: the spent amount is recorded before the transfer.
    function test_agentReentrancyCannotExceedLimit() public {
        CallbackERC20(FIX_CB_TOKEN).mint(address(vault), 100e18);
        ReentrantAgent r = ReentrantAgent(payable(FIX_AGENT_REENTER));
        string[2] memory names = ["agent_reenter_eth_n0", "agent_reenter_cb_n0"];
        address[2] memory tokens = [ETH, FIX_CB_TOKEN];
        uint256[2] memory limits = [uint256(1 ether), 50e18];
        for (uint256 i; i < 2; ++i) {
            (address tk, uint256 lim) = (tokens[i], limits[i]);
            uint256 snap = vm.snapshotState();
            _exec(_case(names[i], SET_AGENT, abi.encode(FIX_AGENT_REENTER, tk, _addrs(FIX_AGENT_REENTER), lim, EXP)));
            uint256 part = lim * 6 / 10;
            uint256 armed = vm.snapshotState();
            // Outer 60%, re-entry 60%: refused with the 40% that is left.
            r.arm(vault, tk, part);
            r.spend(tk, part);
            assertTrue(r.attempted());
            assertFalse(r.reentrySucceeded());
            assertEq(r.reentryError(), _overLimit(lim - part));
            assertEq(vault.agentSpent(FIX_AGENT_REENTER), part);
            assertEq(_bal(tk, FIX_AGENT_REENTER), part);
            vm.revertToState(armed);

            // Outer 60%, re-entry exactly the 40% left: allowed, and the limit is then used up.
            r.arm(vault, tk, lim - part);
            r.spend(tk, part);
            assertTrue(r.reentrySucceeded());
            assertEq(vault.agentSpent(FIX_AGENT_REENTER), lim);
            assertEq(_bal(tk, FIX_AGENT_REENTER), lim);
            _aspendReverts(FIX_AGENT_REENTER, tk, FIX_AGENT_REENTER, 1, _overLimit(0));
            vm.revertToState(snap);
        }
    }

    // ---------------------------------------------------------------- reentrancy

    function test_reentrancyCannotReuseSignature() public {
        FixtureCase memory c = _case("eth_reenter", TRANSFER_ETH, _ethParams(FIX_REENTER, 1 ether));
        ReentererV2 r = ReentererV2(payable(FIX_REENTER));
        r.arm(vault, c.kind, c.params, pkMain, c.sig); // re-enter with the very same signature
        _exec(c);
        assertTrue(r.attempted());
        assertFalse(r.reentrySucceeded());
        // The nonce was bumped before the ETH left, so the replayed digest no longer matches.
        assertEq(r.reentryError(), abi.encodeWithSelector(VexV2.InvalidSignature.selector));
        assertEq(FIX_REENTER.balance, 1 ether);
        assertEq(address(vault).balance, 9 ether);
        assertEq(vault.nonce(), 1);
    }

    // ---------------------------------------------------------------- gas (EIP-7825 cap)

    /// @dev Each main-key kind as a transaction would run it: the nested call gets exactly the gas a capped
    /// transaction leaves and must succeed, and the estimated transaction gas must be under the cap. Every measured
    /// call is its own isolated transaction (cold state); state is restored between kinds. CancelRecovery is measured
    /// with a pending proposal. Cap check only: this contract compiles VexV2 in the restricted profile, so the
    /// published gas figures come from test/Gas.t.sol, which measures the canonical artifacts.
    function test_gasPerKindFitsTxCap() public {
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 100e18);
        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (FIX_TOKEN, FIX_NR_TOKEN);
        FixtureRecoveryKey memory r1 = _fixtureRecoveryKey("rec1");
        _propose(0, hThird); // CancelRecovery then has something to clear (no other kind depends on it)

        string[9] memory names = [
            "eth_transfer",
            "erc20_transfer",
            "rotate_next",
            "migrate",
            "set_recovery_rec1_n0",
            "set_guardians_n0",
            "cancel_n0",
            "set_sentinel_n0",
            "unfreeze_n0"
        ];
        string[9] memory labels = [
            "TransferETH",
            "TransferERC20",
            "RotateMain",
            "Migrate_ETH_and_2_tokens",
            "SetRecovery",
            "SetGuardians",
            "CancelRecovery_pending",
            "SetSentinel",
            "Unfreeze_not_frozen"
        ];
        bytes[9] memory params = [
            _ethParams(FIX_ALICE, 1.5 ether),
            abi.encode(FIX_TOKEN, FIX_ALICE, 40e18),
            abi.encode(hNext),
            abi.encode(FIX_NEW_VAULT, tokens),
            abi.encode(r1.pubSeed, r1.root),
            abi.encode(_guardians(G1, G2, G4)),
            bytes(""),
            abi.encode(FIX_S1),
            bytes("")
        ];
        uint8[9] memory kinds = [
            TRANSFER_ETH,
            TRANSFER_ERC20,
            ROTATE_MAIN,
            MIGRATE,
            SET_RECOVERY,
            SET_GUARDIANS,
            CANCEL_RECOVERY,
            SET_SENTINEL,
            UNFREEZE
        ];
        for (uint256 i; i < 9; ++i) {
            FixtureCase memory c = _case(names[i], kinds[i], params[i]);
            uint256 snap = vm.snapshotState();
            bytes memory cd = abi.encodeCall(VexV2.execute, (c.kind, c.params, pkMain, c.sig));
            (bool ok,, uint256 used) = meter.run(address(vault), cd, _capExecGas(cd));
            assertTrue(ok, string.concat(labels[i], ": must succeed with the gas a capped transaction leaves"));
            assertEq(vault.nonce(), 1, labels[i]);
            assertLt(_txGas(used, cd), TX_GAS_CAP, labels[i]);
            vm.revertToState(snap);
        }
    }

    /// @dev freeze (from the sentinel: GasMeter code placed at FIX_S1, which has no code) and Unfreeze of a frozen
    /// vault under the EIP-7825 cap.
    function test_gasFreezeFitsTxCap() public {
        _exec(_case("set_sentinel_n0", SET_SENTINEL, abi.encode(FIX_S1)));
        vm.etch(FIX_S1, address(meter).code);
        _measure("Freeze", GasMeter(FIX_S1), abi.encodeCall(VexV2.freeze, ()));
        assertTrue(vault.frozen());
        FixtureCase memory u = _case("unfreeze_n1", UNFREEZE, "");
        _measure("Unfreeze_frozen", meter, abi.encodeCall(VexV2.execute, (u.kind, u.params, pkMain, u.sig)));
        assertFalse(vault.frozen());
    }

    /// @dev SetDailyKey with 8 tokens (first install, and replacing 8 by 8: the worst case) and dailySpend (ETH,
    /// ERC-20; from D1, GasMeter code placed at FIX_D1, which has no code) under the EIP-7825 cap.
    function test_gasDailyFitsTxCap() public {
        (address[] memory t, uint256[] memory l) = _daily8(false);
        FixtureCase memory c = _case("daily_8_n0", SET_DAILY_KEY, abi.encode(FIX_D1, t, l));
        _measure("SetDailyKey_8_tokens", meter, abi.encodeCall(VexV2.execute, (c.kind, c.params, pkMain, c.sig)));
        assertEq(vault.dailyKey(), FIX_D1);

        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        vm.etch(FIX_D1, address(meter).code);
        GasMeter d1 = GasMeter(FIX_D1);
        _measure("DailySpend_ETH", d1, abi.encodeCall(VexV2.dailySpend, (ETH, FIX_ALICE, 0.5 ether)));
        _measure("DailySpend_ERC20", d1, abi.encodeCall(VexV2.dailySpend, (FIX_TOKEN, FIX_ALICE, 1e18)));
        assertEq(FIX_ALICE.balance, 0.5 ether);
        assertEq(MockERC20(FIX_TOKEN).balanceOf(FIX_ALICE), 1e18);

        (address[] memory t2, uint256[] memory l2) = _daily8(true);
        c = _case("daily_8_other_n1", SET_DAILY_KEY, abi.encode(FIX_D2, t2, l2));
        _measure(
            "SetDailyKey_replace_8_by_8", meter, abi.encodeCall(VexV2.execute, (c.kind, c.params, pkMain, c.sig))
        );
        assertEq(vault.dailyKey(), FIX_D2);
    }

    /// @dev SetAgent with 8 recipients (first install, and replacing 8 by 8: the worst case), RevokeAgent of that
    /// agent, and agentSpend (ERC-20 to the 8th recipient: the longest list scan; ETH) from the agent (GasMeter code
    /// placed at the agent's address, which has no code) under the EIP-7825 cap.
    function test_gasAgentFitsTxCap() public {
        uint256 snap = vm.snapshotState();
        address[] memory r = _r8(false);
        FixtureCase memory c = _case("agent_8r_n0", SET_AGENT, abi.encode(FIX_A1, FIX_TOKEN, r, uint256(50e18), EXP));
        _measure("SetAgent_8_recipients", meter, abi.encodeCall(VexV2.execute, (c.kind, c.params, pkMain, c.sig)));
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        vm.etch(FIX_A1, address(meter).code);
        _measure(
            "AgentSpend_ERC20_8th_recipient",
            GasMeter(FIX_A1),
            abi.encodeCall(VexV2.agentSpend, (FIX_TOKEN, r[7], 1e18))
        );
        assertEq(MockERC20(FIX_TOKEN).balanceOf(r[7]), 1e18);

        c = _case("agent_8r_other_n1", SET_AGENT, abi.encode(FIX_A1, FIX_TOKEN, _r8(true), uint256(50e18), EXP));
        _measure("SetAgent_replace_8_by_8", meter, abi.encodeCall(VexV2.execute, (c.kind, c.params, pkMain, c.sig)));
        c = _case("revoke_a1_n2", REVOKE_AGENT, abi.encode(FIX_A1));
        _measure("RevokeAgent_8_recipients", meter, abi.encodeCall(VexV2.execute, (c.kind, c.params, pkMain, c.sig)));
        assertEq(vault.agents().length, 0);
        vm.revertToState(snap);

        _exec(_case("agent_eth_n0", SET_AGENT, _agentEth()));
        vm.etch(FIX_A2, address(meter).code);
        _measure("AgentSpend_ETH", GasMeter(FIX_A2), abi.encodeCall(VexV2.agentSpend, (ETH, FIX_ALICE, 0.5 ether)));
        assertEq(FIX_ALICE.balance, 0.5 ether);
    }

    /// @dev One recovery call run as a capped transaction would run it; asserts it succeeds and fits the cap.
    function _measure(string memory label, GasMeter m, bytes memory cd) internal {
        (bool ok,, uint256 used) = m.run(address(vault), cd, _capExecGas(cd));
        assertTrue(ok, string.concat(label, ": must succeed with the gas a capped transaction leaves"));
        assertLt(_txGas(used, cd), TX_GAS_CAP, label);
        emit log_named_uint(string.concat(label, " (tx gas, estimate)"), _txGas(used, cd));
    }

    /// @dev propose / approve / finalize under the EIP-7825 cap (cancel is covered by test_gasPerKindFitsTxCap).
    /// GasMeter makes the call itself, so for approvals its code is placed at
    /// guardian G1's address (G1 has no code) and the call reaches the vault from G1.
    function test_gasRecoveryFitsTxCap() public {
        uint256 snap = vm.snapshotState();

        // Recovery key proposal (WOTS+ verify, one leaf, pending written).
        bytes memory sig = _recSig(rec0, 0, hNext);
        _measure("ProposeRecovery", meter, abi.encodeCall(VexV2.proposeRecovery, (hNext, sig)));
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_RECOVERY_KEY);

        // Finalize at eta.
        vm.warp(T0 + DELAY);
        _measure("FinalizeRecovery", meter, abi.encodeCall(VexV2.finalizeRecovery, ()));
        assertEq(vault.mainKeyHash(), hNext);
        vm.revertToState(snap);

        // Guardian approvals from G1 (GasMeter code at G1): as the second approval (creates the proposal) and as the
        // first (records only).
        vm.etch(G1, address(meter).code);
        GasMeter g1 = GasMeter(G1);
        _approve(G2, hNext);
        _measure("ApproveRecovery_second", g1, abi.encodeCall(VexV2.approveRecovery, (hNext)));
        _assertPending(hNext, uint64(T0) + DELAY, SOURCE_GUARDIANS);
        vm.revertToState(snap);
        vm.etch(G1, address(meter).code);
        _measure("ApproveRecovery_first", g1, abi.encodeCall(VexV2.approveRecovery, (hNext)));
        _assertNoPending();
    }
}
