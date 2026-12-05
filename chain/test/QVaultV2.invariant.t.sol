// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {QVaultV2} from "../src/QVaultV2.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {WotsSigner} from "./utils/WotsSigner.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MlDsaFixtures} from "./utils/MlDsaFixtures.sol";

/// @notice Drives QVaultV2's recovery state machine with random sequences of: recovery-key proposals (fresh leaves,
/// reused leaves, forged signatures), guardian approvals (real guardians and an outsider, random targets), finalize,
/// time warps, and main-key actions (valid spends, cancels and rotations from test/vectors/v2-invariant-fixtures.json,
/// plus spends that must fail: wrong key, tampered, wrong nonce, altered params).
///
/// The handler keeps its own model and counts every disagreement in `violations`:
///   - the main key may change only through a successful RotateMain (to the signed target) or a successful
///     finalizeRecovery at least RECOVERY_DELAY after the proposal the handler saw being created;
///   - a proposal may only be created by a valid recovery signature with an unused leaf, or by the second distinct
///     current guardian approving the same key since the last cancel / finalize; never while one is pending;
///   - ETH leaves the vault only through a successful valid main-key spend.
contract RecoveryHandler is Test, MlDsaFixtures {
    uint256 public constant DELAY = 48 hours;
    uint256 public constant REAL_LEAVES = 12;
    address public constant OUTSIDER = address(0xBAD);
    bytes32 public constant WRONG_SEED = keccak256("invariant attacker recovery seed");

    QVaultV2 public immutable vault;
    MlDsa65Verifier public immutable ml;
    SparseWotsTree public immutable rec;
    WotsSigner public immutable forger;

    // Main keys (fixture order main, next, third) and the targets proposals pick from.
    bytes32[3] public keyHash;
    bytes[3] internal pk;
    bytes32[5] public targets; // main, next, third, unregistered, zero
    address[4] public approvers; // G1, G2, G3, OUTSIDER

    // Fixture signatures: sigs[key][nonce][action], action 0 spend, 1 cancel, 2 rotate.
    uint256 public immutable nonces;
    mapping(uint256 => mapping(uint256 => mapping(uint256 => bytes))) internal sigs;
    mapping(uint256 => mapping(uint256 => mapping(uint256 => bytes))) internal fparams;
    uint256 public immutable spendAmount;

    // Model.
    bytes32 public ghostMain;
    bool public ghostPending;
    bytes32 public ghostTarget;
    uint256 public ghostProposedAt;
    uint256 public ghostDeposits;
    uint256 public ghostSpent;
    uint256 public modelEpoch; // bumped on every successful cancel / finalize
    mapping(uint256 => mapping(bytes32 => uint256)) public modelApprovals;
    mapping(uint256 => bool) public modelLeafUsed;
    uint256 public violations;

    // Coverage counters.
    uint256 public calls;
    uint256 public proposed;
    uint256 public guardianProposed;
    uint256 public finalized;
    uint256 public cancelled;
    uint256 public rotated;
    uint256 public spent;
    uint256 public tooEarly;

    constructor(QVaultV2 v, MlDsa65Verifier m, SparseWotsTree r, bytes32[5] memory t, bytes[3] memory pks) {
        vault = v;
        ml = m;
        rec = r;
        forger = new WotsSigner();
        targets = t;
        for (uint256 i; i < 3; ++i) {
            keyHash[i] = t[i];
            pk[i] = pks[i];
        }
        approvers = [FIX_G1, FIX_G2, FIX_G3, OUTSIDER];
        ghostMain = v.mainKeyHash();

        string memory j = vm.readFile(INV_FIXTURES);
        nonces = vm.parseJsonUint(j, ".nonces");
        spendAmount = vm.parseJsonUint(j, ".spend");
        string[3] memory names = ["main", "next", "third"];
        string[3] memory acts = ["_spend_n", "_cancel_n", "_rotate_n"];
        for (uint256 k; k < 3; ++k) {
            for (uint256 n; n < nonces; ++n) {
                for (uint256 a; a < 3; ++a) {
                    FixtureCase memory c = _caseFrom(j, string.concat(names[k], acts[a], vm.toString(n)));
                    require(c.nonce == n && keccak256(bytes(c.key)) == keccak256(bytes(names[k])), "fixture layout");
                    require(c.digest == _specDigest(n, c.kind, c.params), "fixture digest drift");
                    sigs[k][n][a] = c.sig;
                    fparams[k][n][a] = c.params;
                }
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    function _specDigest(uint256 n, uint8 kind, bytes memory params) internal view returns (bytes32) {
        return
            keccak256(
                abi.encode(keccak256("QVAULT_V2_ACTION"), block.chainid, address(vault), n, kind, keccak256(params))
            );
    }

    function _specRecoveryDigest(uint256 rn, bytes32 h) internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("QVAULT_V2_RECOVERY"), block.chainid, address(vault), rn, h));
    }

    function _keyIndex(bytes32 h) internal view returns (bool found, uint256 idx) {
        for (uint256 i; i < 3; ++i) if (keyHash[i] == h) return (true, i);
    }

    function _validTarget(bytes32 h) internal view returns (bool) {
        return h != bytes32(0) && ml.isRegistered(h) && h != ghostMain;
    }

    function _vaultPending() internal view returns (bool has, bytes32 h, uint64 eta, uint8 source) {
        (h, eta, source) = vault.pending();
        has = eta != 0;
    }

    function _popcount(uint256 x) internal pure returns (uint256 c) {
        for (; x != 0; x &= x - 1) ++c;
    }

    /// @dev After every call: the vault's main key must equal the model's.
    modifier checked() {
        calls++;
        _;
        if (vault.mainKeyHash() != ghostMain) violations++;
        (bool has, bytes32 h, uint64 eta,) = _vaultPending();
        if (has != ghostPending) violations++;
        if (has && (h != ghostTarget || eta != ghostProposedAt + DELAY)) violations++;
    }

    function _proposalCreated(bytes32 h) internal {
        ghostPending = true;
        ghostTarget = h;
        ghostProposedAt = block.timestamp;
    }

    function _clearPending() internal {
        ghostPending = false;
        ghostTarget = bytes32(0);
        ghostProposedAt = 0;
        modelEpoch++;
    }

    // ------------------------------------------------------------------ actions

    function deposit(uint96 amount) external checked {
        vm.deal(address(this), amount);
        (bool ok,) = address(vault).call{value: amount}("");
        require(ok);
        ghostDeposits += amount;
    }

    function warp(uint32 secs) external checked {
        vm.warp(block.timestamp + bound(secs, 0, 72 hours));
    }

    /// @dev Recovery-key proposal with a genuine signature: leaf in [0, REAL_LEAVES) (reuse happens).
    function propose(uint8 targetSeed, uint8 leafSeed) external checked {
        bytes32 h = targets[targetSeed % 5];
        uint32 leaf = uint32(leafSeed % REAL_LEAVES);
        bytes memory sig = rec.signLeaf(leaf, _specRecoveryDigest(vault.recoveryNonce(), h));
        try vault.proposeRecovery(h, sig) {
            if (ghostPending || modelLeafUsed[leaf] || !_validTarget(h)) violations++;
            modelLeafUsed[leaf] = true;
            proposed++;
            _proposalCreated(h);
        } catch {}
    }

    /// @dev Forged recovery signature (genuine WOTS signature from another key, or a random well-shaped blob).
    function proposeForged(uint8 targetSeed, bytes32 junk, bool shaped) external checked {
        bytes32 h = targets[targetSeed % 5];
        bytes memory sig;
        if (shaped) {
            bytes32[67] memory chains;
            bytes32[10] memory path;
            for (uint256 i; i < 67; ++i) chains[i] = keccak256(abi.encode(junk, i));
            for (uint256 i; i < 10; ++i) path[i] = keccak256(abi.encode(junk, "p", i));
            sig = abi.encode(uint32(uint256(junk) % 1024), chains, path);
        } else {
            (,, sig) = forger.signSynthetic(WRONG_SEED, uint32(uint256(junk) % 1024), vault.recoveryDigest(h));
        }
        try vault.proposeRecovery(h, sig) {
            violations++;
        } catch {}
    }

    function approve(uint8 whoSeed, uint8 targetSeed) external checked {
        uint256 who = whoSeed % 4;
        // Mostly a registered key (so approvals can meet), sometimes unregistered or zero.
        bytes32 h = targetSeed % 8 < 6 ? keyHash[targetSeed % 3] : targets[3 + targetSeed % 2];
        vm.prank(approvers[who]);
        try vault.approveRecovery(h) {
            uint256 bit = 1 << who;
            uint256 mask = modelApprovals[modelEpoch][h];
            if (who == 3 || ghostPending || mask & bit != 0 || !_validTarget(h)) violations++;
            mask |= bit;
            modelApprovals[modelEpoch][h] = mask;
            (bool has,,,) = _vaultPending();
            if (_popcount(mask) >= 2) {
                if (!has) violations++; // a second distinct approval must create the proposal
                guardianProposed++;
                _proposalCreated(h);
            } else if (has) {
                violations++; // one approval alone created a proposal
            }
        } catch {}
    }

    function finalize() external checked {
        bool early = ghostPending && block.timestamp < ghostProposedAt + DELAY;
        try vault.finalizeRecovery() {
            if (!ghostPending || block.timestamp < ghostProposedAt + DELAY) violations++;
            ghostMain = ghostTarget;
            finalized++;
            _clearPending();
        } catch {
            if (early) tooEarly++;
        }
    }

    /// @dev A valid main-key action at the current nonce: 0 spend, 1 cancel, 2 rotate.
    function mainAction(uint8 actionSeed) external checked {
        uint256 n = vault.nonce();
        (bool found, uint256 k) = _keyIndex(vault.mainKeyHash());
        if (!found || n >= nonces) return;
        uint256 a = actionSeed % 3;
        uint8 kind = a == 0 ? 0 : (a == 1 ? 6 : 2);
        bytes memory p = fparams[k][n][a];
        uint256 before = address(vault).balance;
        try vault.execute(kind, p, pk[k], sigs[k][n][a]) {
            if (a == 0) {
                ghostSpent += spendAmount;
                spent++;
            } else if (a == 1) {
                cancelled++;
                _clearPending();
            } else {
                ghostMain = abi.decode(p, (bytes32));
                rotated++;
            }
        } catch {
            // Only a spend may fail (insufficient balance); cancel and rotate are always valid here.
            if (a != 0 || before >= spendAmount) violations++;
        }
    }

    /// @dev Spends that must fail: 0 a non-current key's valid signature, 1 tampered signature, 2 next nonce's
    /// signature, 3 altered amount, 4 truncated signature.
    function badSpend(uint8 mode, uint16 bit) external checked {
        uint256 n = vault.nonce();
        (bool found, uint256 k) = _keyIndex(vault.mainKeyHash());
        if (!found || n >= nonces) return;
        mode = mode % 5;
        bytes memory p = fparams[k][n][0];
        bytes memory s = sigs[k][n][0];
        bytes memory key = pk[k];
        if (mode == 0) {
            uint256 other = (k + 1 + (bit % 2)) % 3;
            s = sigs[other][n][0];
            key = pk[other];
        } else if (mode == 1) {
            s = bytes.concat(s);
            uint256 b = bit % (s.length * 8);
            s[b / 8] = s[b / 8] ^ bytes1(uint8(1) << uint8(b % 8));
        } else if (mode == 2) {
            if (n + 1 >= nonces) return;
            s = sigs[k][n + 1][0];
        } else if (mode == 3) {
            p = abi.encode(FIX_ALICE, spendAmount * 100);
        } else {
            bytes memory t = new bytes(s.length - 1 - (bit % 64));
            for (uint256 i; i < t.length; ++i) t[i] = s[i];
            s = t;
        }
        try vault.execute(0, p, key, s) {
            violations++;
        } catch {}
    }

    receive() external payable {}
}

contract QVaultV2InvariantTest is Test, MlDsaFixtures {
    uint256 constant START = 10 ether;

    QVaultV2 vault;
    RecoveryHandler handler;

    function setUp() public {
        vm.chainId(FIX_CHAIN_ID);
        vm.warp(1_700_000_000);
        MlDsa65Verifier ml = new MlDsa65Verifier();
        WotsMerkleVerifier wots = new WotsMerkleVerifier();
        bytes[3] memory pks;
        bytes32[5] memory t;
        (pks[0], t[0]) = _fixtureKey("main");
        (pks[1], t[1]) = _fixtureKey("next");
        (pks[2], t[2]) = _fixtureKey("third");
        (, t[3]) = _fixtureKey("unregistered");
        for (uint256 i; i < 3; ++i) ml.register(pks[i]);

        uint32[] memory leaves = new uint32[](12);
        for (uint32 i; i < 12; ++i) leaves[i] = i;
        SparseWotsTree rec = new SparseWotsTree(keccak256("invariant recovery seed"), leaves);

        address[3] memory g = [FIX_G1, FIX_G2, FIX_G3];
        deployCodeTo(
            "QVaultV2.sol:QVaultV2",
            abi.encode(address(ml), address(wots), t[0], rec.pubSeed(), rec.root(), g),
            FIX_VAULT
        );
        vault = QVaultV2(payable(FIX_VAULT));
        vm.deal(address(vault), START);

        handler = new RecoveryHandler(vault, ml, rec, t, pks);
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](10);
        sel[0] = RecoveryHandler.deposit.selector;
        sel[1] = RecoveryHandler.warp.selector;
        sel[2] = RecoveryHandler.propose.selector;
        sel[3] = RecoveryHandler.proposeForged.selector;
        sel[4] = RecoveryHandler.approve.selector;
        sel[5] = RecoveryHandler.finalize.selector;
        sel[6] = RecoveryHandler.mainAction.selector;
        sel[7] = RecoveryHandler.badSpend.selector;
        sel[8] = RecoveryHandler.warp.selector; // time passes often
        sel[9] = RecoveryHandler.approve.selector; // approvals need to meet
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    function invariant_mainKeyOnlyChangesLegitimately() public view {
        assertEq(handler.violations(), 0, "model violations");
        assertEq(vault.mainKeyHash(), handler.ghostMain(), "main key");
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    function invariant_balanceOnlyDropsWithValidSpend() public view {
        assertEq(address(vault).balance, START + handler.ghostDeposits() - handler.ghostSpent(), "balance");
        assertEq(handler.violations(), 0, "model violations");
    }

    /// @dev Coverage of each run (shown with -vv): the paths the model checks were actually taken.
    function afterInvariant() external view {
        assertGt(handler.calls(), 0);
        console2.log(
            string.concat(
                "coverage proposed=",
                vm.toString(handler.proposed()),
                " guardianProposed=",
                vm.toString(handler.guardianProposed()),
                " finalized=",
                vm.toString(handler.finalized()),
                " tooEarly=",
                vm.toString(handler.tooEarly()),
                " cancelled=",
                vm.toString(handler.cancelled()),
                " rotated=",
                vm.toString(handler.rotated()),
                " spent=",
                vm.toString(handler.spent())
            )
        );
    }
}
