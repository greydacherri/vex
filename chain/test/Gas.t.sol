// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vex} from "../src/Vex.sol";
import {VexFactory} from "../src/VexFactory.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {VexV2} from "../src/VexV2.sol";
import {VexFactoryV2} from "../src/VexFactoryV2.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {NoReturnERC20} from "./mocks/NoReturnERC20.sol";
import {MlDsaFixtures} from "./utils/MlDsaFixtures.sol";
import {GasMeter, TxGas} from "./utils/TxGas.sol";

/// @dev Accepts every signature as leaf 0. WOTS verification cost depends on the digest (chain
/// lengths), and the digest depends on the vault address and params, so comparing two action kinds
/// through the real verifier mixes in digest noise. This isolates the action-dependent cost.
contract AcceptAllVerifier is IPQVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool, uint256) {
        return (true, 0);
    }
}

contract Nop {
    uint256 public x;

    function touch() external {
        x = 1;
    }

    event Read(uint256);

    /// @dev Not a view (so the call is its own transaction under isolate): one cold SLOAD.
    function read() external {
        emit Read(x);
    }
}

/// @notice Measures gas per action for stage 1 (Vex) as a transaction would pay it. Each action is its own test function.
///
/// Method. forge runs with isolate = true: a state-changing call made directly from a test body is run as its own
/// transaction, and a gasleft() delta around it is the gas of that WHOLE transaction (21,000 base cost + calldata, or the
/// EIP-7623 calldata floor, + execution). test_directCallDeltaIsWholeTransaction pins that. Earlier versions of this file
/// measured such a direct call and then added 21,000 + calldata again, which counted the base cost and calldata twice
/// (stage-1 figures were too high by about 21,000 + calldata gas). Calls are now made through GasMeter (a nested call
/// inside one isolated transaction), so:
///   <name>_exec  gas the nested call used: execution only (it includes the CALL itself, so it over-states slightly).
///   <name>_tx    21,000 + max(calldata gas + exec, EIP-7623 floor): an estimate of the gas of a transaction sending
///                that call (calldata gas: 4 per zero byte, 16 per non-zero byte). No access-list or refund effects.
///                The measured target is cold, as the first call of a transaction would see it, except that a real
///                transaction's destination is already warm (2,600 gas less than shown for the entry contract).
/// Every action must also succeed with exactly the gas a transaction under the EIP-7825 cap leaves, and fit under it.
///
/// Cold state: everything that changes state is created in setUp (committed before the test body runs), and each
/// measured call is its own isolated transaction, so an earlier call from the test body does not warm later ones
/// (test_callsFromTestStartCold). Warmth inside the measured call (e.g. the verifier called twice) is real and included.
/// Output: gas/actions/<name>.txt, one `name value` per line, rendered into the docs by scripts/render-proof.mjs.
contract GasTest is Test, TxGas {
    bytes32 constant SEED = keccak256("vex gas seed");
    bytes32 constant SEED2 = keccak256("vex gas seed 2");

    VexFactory factory;
    SparseWotsTree tree;
    SparseWotsTree nextTree;
    Vex vault;
    MockERC20 token;
    address newVault;
    address alice = address(0xA11CE);
    Vex flatVault; // same Vex code, constant-cost verifier (see AcceptAllVerifier)
    GasMeter meter;

    function setUp() public {
        vm.chainId(46630);
        meter = new GasMeter();
        factory = new VexFactory(new WotsMerkleVerifier());
        uint32[] memory leaves = new uint32[](1);
        tree = new SparseWotsTree(SEED, leaves);
        nextTree = new SparseWotsTree(SEED2, leaves);
        vault = Vex(payable(factory.create(tree.pubSeed(), tree.root())));
        vm.deal(address(vault), 10 ether);
        token = new MockERC20();
        token.mint(address(vault), 100e18);
        newVault = factory.create(keccak256("new ps"), keccak256("new root"));
        flatVault = new Vex(new AcceptAllVerifier(), tree.pubSeed(), tree.root());
        vm.deal(address(flatVault), 10 ether);
        token.mint(address(flatVault), 100e18);
    }

    /// @dev Runs `cd` against `target` as a nested call with the gas a capped transaction leaves, asserts success and
    /// that the estimated transaction fits the cap, and writes the figures.
    function _measure(string memory name, address target, bytes memory cd) internal {
        (bool ok,, uint256 used) = meter.run(target, cd, _capExecGas(cd));
        assertTrue(ok, "must succeed with the gas a capped transaction leaves");
        uint256 txGas = _txGas(used, cd);
        assertLt(txGas, TX_GAS_CAP, "transaction over the cap");
        vm.writeFile(
            string.concat("./gas/actions/", name, ".txt"),
            string.concat(name, "_exec ", vm.toString(used), "\n", name, "_tx ", vm.toString(txGas), "\n")
        );
    }

    function _run(string memory name, uint8 kind, bytes memory params) internal {
        bytes memory sig = tree.signLeaf(0, vault.digest(kind, params));
        _measure(name, address(vault), abi.encodeCall(Vex.execute, (kind, params, sig)));
    }

    /// @dev Pins the finding behind the method: a state-changing call straight from the test body is a whole
    /// transaction, so its gasleft() delta is at least the 21,000 base cost. (A view call is a staticcall and is not.)
    function test_directCallDeltaIsWholeTransaction() public {
        Nop nop = new Nop();
        uint256 g = gasleft();
        nop.touch();
        g = g - gasleft();
        assertGe(g, 21000, "direct state-changing call includes the base transaction cost");
        // The same call through GasMeter is only the nested call.
        (bool ok,, uint256 used) = meter.run(address(nop), abi.encodeCall(Nop.touch, ()), 1_000_000);
        assertTrue(ok);
        assertLt(used, 21000);
    }

    /// @dev Sanity check on the method: two consecutive isolated calls from the test body cost the same (within a few gas
    /// of measurement noise), and both include the cold account (2,600) and cold slot (2,100) access, so nothing is
    /// carried over from earlier calls. (View calls are staticcalls, are not isolated, and would share warmth.)
    function test_callsFromTestStartCold() public {
        Nop nop = new Nop();
        bytes memory cd = abi.encodeCall(Nop.read, ());
        (, , uint256 first) = meter.run(address(nop), cd, 1_000_000);
        (, , uint256 second) = meter.run(address(nop), cd, 1_000_000);
        assertApproxEqAbs(first, second, 50, "second call must not be cheaper (would mean warm state carried over)");
        assertGe(first, 2600 + 2100, "call must include cold account and cold slot access");
    }

    function test_gasFactoryCreate() public {
        bytes32 ps = keccak256("gas ps");
        bytes32 rt = keccak256("gas root");
        _measure("factory_create", address(factory), abi.encodeCall(VexFactory.create, (ps, rt)));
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

/// @notice The same measurements for stage 2 (VexV2, VexFactoryV2, ML-DSA register), written to
/// gas/actions/v2_<name>.txt with the method described on GasTest.
///
/// Canonical code. This file imports the via_ir-restricted ML-DSA sources, so forge compiles VexV2 and VexFactoryV2
/// as seen from here in the `mldsa` profile. Those are not the contracts that ship, so they are NOT deployed from their
/// imported types: the vault and the factory come from the default-profile artifacts (out/*.json), exactly as the deploy
/// script ships them. (The ML-DSA verifier is always built with via_ir, as upstream does.)
///
/// Signatures come from test/vectors/v2-fixtures.json (ML-DSA-65 main key, signed in JS for a vault at FIX_VAULT) and
/// from the sparse recovery tree "rec0" (signed in Solidity). Every fixture is checked against the vault's own digest.
contract GasV2Test is Test, MlDsaFixtures, TxGas {
    string constant CANON_VAULT = "out/VexV2.sol/VexV2.json";
    string constant CANON_FACTORY = "out/VexFactoryV2.sol/VexFactoryV2.json";
    uint256 constant T0 = 1_700_000_000;
    uint64 constant DELAY = 48 hours;

    MlDsa65Verifier ml;
    WotsMerkleVerifier wots;
    GasMeter meter;
    VexV2 vault;
    VexFactoryV2 factory;
    SparseWotsTree rec0;
    bytes32 recSeed;
    bytes32 recRoot;

    bytes pkMain;
    bytes32 hMain;
    bytes32 hNext;
    bytes pkUnreg;

    function setUp() public {
        vm.chainId(FIX_CHAIN_ID);
        vm.warp(T0);
        ml = new MlDsa65Verifier();
        wots = new WotsMerkleVerifier();
        meter = new GasMeter();
        (pkMain, hMain) = _fixtureKey("main");
        (, hNext) = _fixtureKey("next");
        (pkUnreg,) = _fixtureKey("unregistered"); // left unregistered: test_gasRegister registers it
        bytes memory pkNext;
        (pkNext,) = _fixtureKey("next");
        ml.register(pkMain);
        ml.register(pkNext);

        FixtureRecoveryKey memory r = _fixtureRecoveryKey("rec0");
        rec0 = new SparseWotsTree(r.seed, r.realLeaves);
        assertEq(rec0.pubSeed(), r.pubSeed, "rec0 pubSeed");
        assertEq(rec0.root(), r.root, "rec0 root");
        (recSeed, recRoot) = rec0.key();

        deployCodeTo(CANON_VAULT, abi.encode(address(ml), address(wots), hMain, recSeed, recRoot, _g(FIX_G1, FIX_G2, FIX_G3)), FIX_VAULT);
        vault = VexV2(payable(FIX_VAULT));
        vm.deal(address(vault), 10 ether);
        vm.etch(FIX_TOKEN, address(new MockERC20()).code);
        vm.etch(FIX_NR_TOKEN, address(new NoReturnERC20()).code);
        MockERC20(FIX_TOKEN).mint(address(vault), 100e18);
        NoReturnERC20(FIX_NR_TOKEN).mint(address(vault), 100e18);
        factory = VexFactoryV2(deployCode(CANON_FACTORY, abi.encode(address(ml), address(wots))));
    }

    function _g(address a, address b, address c) internal pure returns (address[3] memory g) {
        (g[0], g[1], g[2]) = (a, b, c);
    }

    function _measure(string memory name, address target, bytes memory cd) internal {
        _measureFrom(meter, name, target, cd);
    }

    /// @dev As _measure, with `m` as the caller of `target` (a guardian approving: GasMeter code placed at its address).
    function _measureFrom(GasMeter m, string memory name, address target, bytes memory cd) internal {
        (bool ok,, uint256 used) = m.run(target, cd, _capExecGas(cd));
        assertTrue(ok, "must succeed with the gas a capped transaction leaves");
        uint256 txGas = _txGas(used, cd);
        assertLt(txGas, TX_GAS_CAP, "transaction over the cap");
        vm.writeFile(
            string.concat("./gas/actions/v2_", name, ".txt"),
            string.concat("v2_", name, "_exec ", vm.toString(used), "\n", "v2_", name, "_tx ", vm.toString(txGas), "\n")
        );
    }

    /// @dev A main-key action from the fixture file, checked against the vault's digest, run as `execute`.
    function _execMain(string memory name, string memory fixture, uint8 kind, bytes memory params) internal {
        FixtureCase memory c = _fixtureCase(fixture);
        assertEq(c.kind, kind, "fixture kind");
        assertEq(c.params, params, "fixture params");
        assertEq(c.nonce, vault.nonce(), "fixture nonce");
        assertEq(c.digest, vault.digest(kind, params), "fixture digest");
        _measure(name, address(vault), abi.encodeCall(VexV2.execute, (kind, params, pkMain, c.sig)));
        assertEq(vault.nonce(), 1, "executed");
    }

    function _recSig(uint32 leaf, bytes32 h) internal view returns (bytes memory) {
        return rec0.signLeaf(leaf, vault.recoveryDigest(h));
    }

    // ---- register, create

    /// @dev One-time cost per key (the verifier precomputes the key into a contract). Fresh key, cold verifier.
    function test_gasRegister() public {
        assertFalse(ml.isRegistered(keccak256(pkUnreg)));
        _measure("register", address(ml), abi.encodeCall(MlDsa65Verifier.register, (pkUnreg)));
        assertTrue(ml.isRegistered(keccak256(pkUnreg)));
    }

    function test_gasCreateV2() public {
        address[3] memory g = _g(FIX_G1, FIX_G2, FIX_G3);
        address predicted = factory.predict(hMain, recSeed, recRoot, g);
        _measure("create", address(factory), abi.encodeCall(VexFactoryV2.create, (hMain, recSeed, recRoot, g)));
        assertGt(predicted.code.length, 0, "vault created at the predicted address");
    }

    // ---- main-key actions (execute)

    function test_gasTransferETH() public {
        _execMain("TransferETH", "eth_transfer", 0, abi.encode(FIX_ALICE, 1.5 ether));
    }

    function test_gasTransferERC20() public {
        _execMain("TransferERC20", "erc20_transfer", 1, abi.encode(FIX_TOKEN, FIX_ALICE, 40e18));
    }

    function test_gasRotateMain() public {
        _execMain("RotateMain", "rotate_next", 2, abi.encode(hNext));
    }

    function test_gasMigrate() public {
        address[] memory tokens = new address[](2);
        (tokens[0], tokens[1]) = (FIX_TOKEN, FIX_NR_TOKEN);
        _execMain("Migrate_ETH_and_2_tokens", "migrate", 3, abi.encode(FIX_NEW_VAULT, tokens));
    }

    function test_gasSetRecovery() public {
        FixtureRecoveryKey memory r1 = _fixtureRecoveryKey("rec1");
        _execMain("SetRecovery", "set_recovery_rec1_n0", 4, abi.encode(r1.pubSeed, r1.root));
    }

    function test_gasSetGuardians() public {
        _execMain("SetGuardians", "set_guardians_n0", 5, abi.encode(_g(FIX_G1, FIX_G2, FIX_G4)));
    }

    /// @dev With a pending recovery to clear (the proposal is made first, in its own earlier transaction).
    function test_gasCancelRecovery() public {
        (bytes memory pkThird, bytes32 hThird) = _fixtureKey("third");
        ml.register(pkThird);
        vault.proposeRecovery(hThird, _recSig(0, hThird));
        (bytes32 ph,,) = vault.pending();
        assertEq(ph, hThird, "pending to cancel");
        _execMain("CancelRecovery_pending", "cancel_n0", 6, bytes(""));
        (ph,,) = vault.pending();
        assertEq(ph, bytes32(0), "cancelled");
    }


    // ---- recovery

    function test_gasProposeRecovery() public {
        _measure(
            "ProposeRecovery",
            address(vault),
            abi.encodeCall(VexV2.proposeRecovery, (hNext, _recSig(0, hNext)))
        );
        (bytes32 ph, uint64 eta,) = vault.pending();
        assertEq(ph, hNext);
        assertEq(eta, uint64(T0) + DELAY);
    }

    function test_gasApproveRecoveryFirst() public {
        vm.etch(FIX_G1, address(meter).code); // the guardian is the caller: GasMeter's code at G1's address
        _measureFrom(GasMeter(FIX_G1), "ApproveRecovery_first", address(vault), abi.encodeCall(VexV2.approveRecovery, (hNext)));
        (bytes32 ph,,) = vault.pending();
        assertEq(ph, bytes32(0), "one approval is not a proposal");
    }

    function test_gasApproveRecoverySecond() public {
        vm.prank(FIX_G2);
        vault.approveRecovery(hNext);
        vm.etch(FIX_G1, address(meter).code);
        _measureFrom(GasMeter(FIX_G1), "ApproveRecovery_second", address(vault), abi.encodeCall(VexV2.approveRecovery, (hNext)));
        (bytes32 ph, uint64 eta,) = vault.pending();
        assertEq(ph, hNext);
        assertEq(eta, uint64(T0) + DELAY);
    }

    function test_gasFinalizeRecovery() public {
        vault.proposeRecovery(hNext, _recSig(0, hNext));
        vm.warp(T0 + DELAY);
        _measure("FinalizeRecovery", address(vault), abi.encodeCall(VexV2.finalizeRecovery, ()));
        assertEq(vault.mainKeyHash(), hNext);
    }

    // ---- stage 3: daily key, agents, sentinel (kinds 7-11) and the role entry points

    uint64 constant EXP = uint64(T0 + 30 days);

    function _addrs(uint256 n, uint256 base) internal pure returns (address[] memory a) {
        a = new address[](n);
        for (uint256 i; i < n; ++i) a[i] = address(uint160(base + i + 1));
    }

    /// @dev A main-key action run for real but not measured (a setup step in its own earlier transaction).
    function _prime(string memory fixture, uint8 kind, bytes memory params) internal {
        FixtureCase memory c = _fixtureCase(fixture);
        assertEq(c.kind, kind, "fixture kind");
        assertEq(c.params, params, "fixture params");
        assertEq(c.nonce, vault.nonce(), "fixture nonce");
        assertEq(c.digest, vault.digest(kind, params), "fixture digest");
        vault.execute(kind, params, pkMain, c.sig);
    }

    /// @dev Eight distinct tokens as the generator builds them: ETH, the three mock tokens and 0x7101..0x7104; `other`
    /// = 0x7201..0x7208 (and key D2). Limits 1..8 ether.
    function _daily8(bool other) internal pure returns (bytes memory) {
        address[] memory t = new address[](8);
        uint256[] memory l = new uint256[](8);
        for (uint256 i; i < 8; ++i) {
            if (other) t[i] = address(uint160(0x7200 + i + 1));
            else if (i >= 4) t[i] = address(uint160(0x7100 + i - 3));
            l[i] = (i + 1) * 1 ether;
        }
        if (!other) (t[0], t[1], t[2], t[3]) = (address(0), FIX_TOKEN, FIX_NR_TOKEN, FIX_CB_TOKEN);
        return abi.encode(other ? FIX_D2 : FIX_D1, t, l);
    }

    function _dailyA() internal pure returns (bytes memory) {
        address[] memory t = new address[](3);
        uint256[] memory l = new uint256[](3);
        (t[0], t[1], t[2]) = (address(0), FIX_TOKEN, FIX_NR_TOKEN);
        (l[0], l[1], l[2]) = (1 ether, 50e18, 30e18);
        return abi.encode(FIX_D1, t, l);
    }

    function _agentA() internal pure returns (bytes memory) {
        address[] memory r = new address[](2);
        (r[0], r[1]) = (FIX_ALICE, FIX_BOB);
        return abi.encode(FIX_A1, FIX_TOKEN, r, uint256(50e18), EXP);
    }

    /// @dev Worst case: a daily key with eight tokens is replaced by another key with eight others (clears 8, writes 8).
    function test_gasSetDailyKey_8_tokens() public {
        _prime("daily_8_n0", 7, _daily8(false));
        _execMainAt("SetDailyKey_replace_8_tokens", "daily_8_other_n1", 7, _daily8(true));
        assertEq(vault.dailyKey(), FIX_D2);
    }

    /// @dev Worst case: an agent with eight recipients is replaced by one with eight others.
    function test_gasSetAgent_8_recipients() public {
        _prime("agent_8r_n0", 8, abi.encode(FIX_A1, FIX_TOKEN, _addrs(8, 0xAC00), uint256(50e18), EXP));
        _execMainAt("SetAgent_replace_8_recipients", "agent_8r_other_n1", 8, abi.encode(FIX_A1, FIX_TOKEN, _addrs(8, 0xAD00), uint256(50e18), EXP));
        assertEq(vault.agents().length, 1);
    }

    function test_gasRevokeAgent() public {
        _prime("agent_a_n0", 8, _agentA());
        _execMainAt("RevokeAgent", "revoke_a1_n1", 9, abi.encode(FIX_A1));
        assertEq(vault.agents().length, 0);
    }

    function test_gasSetSentinel() public {
        _execMain("SetSentinel", "set_sentinel_n0", 10, abi.encode(FIX_S1));
        assertEq(vault.sentinel(), FIX_S1);
    }

    /// @dev The vault is frozen first (sentinel installed at n0, frozen); Unfreeze is signed at n1.
    function test_gasUnfreeze() public {
        _prime("set_sentinel_n0", 10, abi.encode(FIX_S1));
        vm.prank(FIX_S1);
        vault.freeze();
        assertTrue(vault.frozen());
        _execMainAt("Unfreeze", "unfreeze_n1", 11, bytes(""));
        assertFalse(vault.frozen());
    }

    function test_gasFreeze() public {
        _prime("set_sentinel_n0", 10, abi.encode(FIX_S1));
        vm.etch(FIX_S1, address(meter).code);
        _measureFrom(GasMeter(FIX_S1), "Freeze", address(vault), abi.encodeCall(VexV2.freeze, ()));
        assertTrue(vault.frozen());
    }

    function test_gasDailySpendETH() public {
        _prime("daily_a_n0", 7, _dailyA());
        vm.etch(FIX_D1, address(meter).code);
        _measureFrom(GasMeter(FIX_D1), "DailySpend_ETH", address(vault), abi.encodeCall(VexV2.dailySpend, (address(0), FIX_ALICE, 0.5 ether)));
        assertEq(vault.dailySpent(address(0)), 0.5 ether);
    }

    function test_gasDailySpendERC20() public {
        _prime("daily_a_n0", 7, _dailyA());
        vm.etch(FIX_D1, address(meter).code);
        _measureFrom(GasMeter(FIX_D1), "DailySpend_ERC20", address(vault), abi.encodeCall(VexV2.dailySpend, (FIX_TOKEN, FIX_ALICE, 10e18)));
        assertEq(vault.dailySpent(FIX_TOKEN), 10e18);
    }

    function test_gasAgentSpend() public {
        _prime("agent_a_n0", 8, _agentA());
        vm.etch(FIX_A1, address(meter).code);
        _measureFrom(GasMeter(FIX_A1), "AgentSpend_ERC20", address(vault), abi.encodeCall(VexV2.agentSpend, (FIX_TOKEN, FIX_ALICE, 10e18)));
        assertEq(vault.agentSpent(FIX_A1), 10e18);
    }

    /// @dev As _execMain after earlier primed actions (the fixture nonce is checked against the vault).
    function _execMainAt(string memory name, string memory fixture, uint8 kind, bytes memory params) internal {
        FixtureCase memory c = _fixtureCase(fixture);
        assertEq(c.kind, kind, "fixture kind");
        assertEq(c.params, params, "fixture params");
        assertEq(c.nonce, vault.nonce(), "fixture nonce");
        assertEq(c.digest, vault.digest(kind, params), "fixture digest");
        _measure(name, address(vault), abi.encodeCall(VexV2.execute, (kind, params, pkMain, c.sig)));
        assertEq(vault.nonce(), c.nonce + 1, "executed");
    }
}
