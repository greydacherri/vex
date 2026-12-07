// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {VexV2} from "../src/VexV2.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {WotsSigner} from "./utils/WotsSigner.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MlDsaFixtures} from "./utils/MlDsaFixtures.sol";

/// @notice Drives VexV2's recovery state machine with random sequences of: recovery-key proposals (fresh leaves,
/// reused leaves, forged signatures), guardian approvals (current and former guardians and an outsider, random
/// targets), finalize, time warps, and main-key actions from test/vectors/v2-invariant-fixtures.json (valid spends,
/// cancels, rotations, SetGuardians and SetRecovery, at any time, including while a proposal is pending), plus spends
/// that must fail (wrong key, tampered, wrong nonce, altered params, truncated).
///
/// The handler keeps its own model and counts every disagreement in `violations`:
///   - the main key may change only through a successful RotateMain (to the signed target) or a successful
///     finalizeRecovery at least RECOVERY_DELAY after the proposal the handler saw being created;
///   - a proposal may only be created by a valid recovery signature of the current recovery key with a leaf unused
///     in the current recovery epoch, or by the second distinct current guardian approving the same key since the
///     last RotateMain / SetRecovery / SetGuardians / cancel / finalize; never while one is pending;
///   - RotateMain, SetRecovery, SetGuardians and CancelRecovery leave nothing pending (checked after every call);
///   - liveness: with a proposal pending and block.timestamp >= eta, finalize succeeds;
///   - ETH leaves the vault only through a successful valid main-key spend.
contract RecoveryHandler is Test, MlDsaFixtures {
    uint256 public constant DELAY = 48 hours;
    address public constant OUTSIDER = address(0xBAD);
    bytes32 public constant WRONG_SEED = keccak256("invariant attacker recovery seed");
    uint256 internal constant SPEND = 0;
    uint256 internal constant CANCEL = 1;
    uint256 internal constant ROTATE = 2;
    uint256 internal constant SET_GUARDIANS = 3;
    uint256 internal constant SET_RECOVERY = 4;
    uint256 internal constant ACTIONS = 5;

    VexV2 public immutable vault;
    MlDsa65Verifier public immutable ml;
    WotsSigner public immutable forger;

    // Main keys (fixture order main, next, third) and the targets proposals pick from.
    bytes32[3] public keyHash;
    bytes[3] internal pk;
    bytes32[5] public targets; // main, next, third, unregistered, zero
    address[5] public approvers; // G1, G2, G3, G4, OUTSIDER

    // Fixture signatures: sigs[key][nonce][action].
    uint256 public immutable nonces;
    mapping(uint256 => mapping(uint256 => mapping(uint256 => bytes))) internal sigs;
    mapping(uint256 => mapping(uint256 => mapping(uint256 => bytes))) internal fparams;
    uint256 public immutable spendAmount;
    // Recovery trees: recTrees[0] is the vault's initial key, recTrees[n + 1] the key SetRecovery installs at nonce n.
    SparseWotsTree[] public recTrees;
    uint256[] public recRealLeaves; // leaves 0 .. recRealLeaves[i] - 1 of recTrees[i] can sign

    // Model.
    bytes32 public ghostMain;
    bool public ghostPending;
    bytes32 public ghostTarget;
    uint256 public ghostProposedAt;
    uint256 public ghostDeposits;
    uint256 public ghostSpent;
    uint256 public modelEpoch; // approval epoch: bumped on every successful clear / finalize
    mapping(uint256 => mapping(bytes32 => uint256)) public modelApprovals; // bit = approver id
    address[3] public modelGuardians;
    uint256 public modelRecTree; // index into recTrees
    mapping(uint256 => mapping(uint256 => bool)) public modelLeafUsed; // recovery tree index => leaf => used
    mapping(bytes32 => bool) public modelUsedMain; // every main key installed so far (none may come back)
    uint256 public violations;
    uint256 public rejected; // valid recovery signatures that burned a leaf without a proposal
    uint256 public rotateBackRefused; // RotateMain to an earlier main key, refused

    // Coverage counters.
    uint256 public calls;
    uint256 public proposed;
    uint256 public guardianProposed;
    uint256 public finalized;
    uint256 public finalizedAtOrAfterEta; // liveness: every due finalize attempt that succeeded
    uint256 public cancelled;
    uint256 public rotated;
    uint256 public guardiansSet;
    uint256 public recoverySet;
    uint256 public clearedWhilePending; // RotateMain / SetGuardians / SetRecovery that killed a proposal
    uint256 public spent;
    uint256 public tooEarly;

    constructor(VexV2 v, MlDsa65Verifier m, SparseWotsTree rec0, bytes32[5] memory t, bytes[3] memory pks) {
        vault = v;
        ml = m;
        forger = new WotsSigner();
        targets = t;
        for (uint256 i; i < 3; ++i) {
            keyHash[i] = t[i];
            pk[i] = pks[i];
            modelGuardians[i] = v.guardians(i);
        }
        approvers = [FIX_G1, FIX_G2, FIX_G3, FIX_G4, OUTSIDER];
        ghostMain = v.mainKeyHash();
        modelUsedMain[ghostMain] = true;
        recTrees.push(rec0);
        recRealLeaves.push(12);

        string memory j = vm.readFile(INV_FIXTURES);
        nonces = vm.parseJsonUint(j, ".nonces");
        spendAmount = vm.parseJsonUint(j, ".spend");
        string[3] memory names = ["main", "next", "third"];
        string[5] memory acts = ["_spend_n", "_cancel_n", "_rotate_n", "_setguardians_n", "_setrecovery_n"];
        for (uint256 k; k < 3; ++k) {
            for (uint256 n; n < nonces; ++n) {
                for (uint256 a; a < ACTIONS; ++a) {
                    FixtureCase memory c = _caseFrom(j, string.concat(names[k], acts[a], vm.toString(n)));
                    require(c.nonce == n && keccak256(bytes(c.key)) == keccak256(bytes(names[k])), "fixture layout");
                    require(c.digest == _specDigest(n, c.kind, c.params), "fixture digest drift");
                    sigs[k][n][a] = c.sig;
                    fparams[k][n][a] = c.params;
                }
            }
        }
        for (uint256 n; n < nonces; ++n) {
            string memory p = string.concat(".recoveryKeys.inv_rec_n", vm.toString(n));
            uint256[] memory leaves = vm.parseJsonUintArray(j, string.concat(p, ".realLeaves"));
            uint32[] memory real = new uint32[](leaves.length);
            for (uint256 i; i < leaves.length; ++i) {
                require(leaves[i] == i, "real leaves are 0..k-1");
                real[i] = uint32(leaves[i]);
            }
            SparseWotsTree tree = new SparseWotsTree(vm.parseJsonBytes32(j, string.concat(p, ".seed")), real);
            require(tree.pubSeed() == vm.parseJsonBytes32(j, string.concat(p, ".pubSeed")), "inv rec pubSeed drift");
            require(tree.root() == vm.parseJsonBytes32(j, string.concat(p, ".root")), "inv rec root drift");
            recTrees.push(tree);
            recRealLeaves.push(leaves.length);
        }
    }

    // ------------------------------------------------------------------ helpers

    function _specDigest(uint256 n, uint8 kind, bytes memory params) internal view returns (bytes32) {
        return
            keccak256(
                abi.encode(keccak256("VEX_V2_ACTION"), block.chainid, address(vault), n, kind, keccak256(params))
            );
    }

    function _specRecoveryDigest(uint256 rn, bytes32 h) internal view returns (bytes32) {
        return keccak256(abi.encode(keccak256("VEX_V2_RECOVERY"), block.chainid, address(vault), rn, h));
    }

    function _keyIndex(bytes32 h) internal view returns (bool found, uint256 idx) {
        for (uint256 i; i < 3; ++i) {
            if (keyHash[i] == h) return (true, i);
        }
    }

    function _validTarget(bytes32 h) internal view returns (bool) {
        return h != bytes32(0) && ml.isRegistered(h) && h != ghostMain && !modelUsedMain[h];
    }

    function _isModelGuardian(address a) internal view returns (bool) {
        if (a == address(0)) return false;
        for (uint256 i; i < 3; ++i) {
            if (modelGuardians[i] == a) return true;
        }
        return false;
    }

    function _vaultPending() internal view returns (bool has, bytes32 h, uint64 eta, uint8 source) {
        (h, eta, source) = vault.pending();
        has = eta != 0;
    }

    function _popcount(uint256 x) internal pure returns (uint256 c) {
        for (; x != 0; x &= x - 1) {
            ++c;
        }
    }

    /// @dev After every call: the vault's main key and pending proposal must equal the model's.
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

    /// @dev Recovery-key proposal with a genuine signature of the current or a former recovery key; the leaf is one
    /// of that tree's real leaves (so reuse happens).
    function propose(uint8 targetSeed, uint8 leafSeed, uint8 treeSeed) external checked {
        bytes32 h = targets[targetSeed % 5];
        // Mostly the current key; sometimes a former one (must fail) or, rarely, a future one (must fail).
        uint256 tree = treeSeed % 8 < 6 ? modelRecTree : uint256(treeSeed) % recTrees.length;
        uint32 leaf = uint32(leafSeed % recRealLeaves[tree]);
        bytes memory sig = recTrees[tree].signLeaf(leaf, _specRecoveryDigest(vault.recoveryNonce(), h));
        uint256 rnBefore = vault.recoveryNonce();
        try vault.proposeRecovery(h, sig) {
            // Only a valid signature of the current key on an unused leaf gets through, and it always burns the leaf.
            if (tree != modelRecTree || modelLeafUsed[tree][leaf]) violations++;
            modelLeafUsed[tree][leaf] = true;
            if (vault.recoveryNonce() != rnBefore + 1) violations++;
            if (!ghostPending && _validTarget(h)) {
                proposed++;
                _proposalCreated(h);
            } else {
                rejected++; // RecoveryRejected: the leaf is spent, nothing else changes (checked by `checked`)
            }
        } catch {
            // Reverting is only right for a former key's signature or a used leaf.
            if (tree == modelRecTree && !modelLeafUsed[tree][leaf]) violations++;
        }
    }

    /// @dev Forged recovery signature (genuine WOTS signature from another key, or a random well-shaped blob).
    function proposeForged(uint8 targetSeed, bytes32 junk, bool shaped) external checked {
        bytes32 h = targets[targetSeed % 5];
        bytes memory sig;
        if (shaped) {
            bytes32[67] memory chains;
            bytes32[10] memory path;
            for (uint256 i; i < 67; ++i) {
                chains[i] = keccak256(abi.encode(junk, i));
            }
            for (uint256 i; i < 10; ++i) {
                path[i] = keccak256(abi.encode(junk, "p", i));
            }
            sig = abi.encode(uint32(uint256(junk) % 1024), chains, path);
        } else {
            (,, sig) = forger.signSynthetic(WRONG_SEED, uint32(uint256(junk) % 1024), vault.recoveryDigest(h));
        }
        try vault.proposeRecovery(h, sig) {
            violations++;
        } catch {}
    }

    function approve(uint8 whoSeed, uint8 targetSeed) external checked {
        uint256 who = whoSeed % 5;
        address a = approvers[who];
        // Mostly a registered key (so approvals can meet), sometimes unregistered or zero.
        bytes32 h = targetSeed % 8 < 6 ? keyHash[targetSeed % 3] : targets[3 + targetSeed % 2];
        vm.prank(a);
        try vault.approveRecovery(h) {
            uint256 bit = 1 << who;
            uint256 mask = modelApprovals[modelEpoch][h];
            if (!_isModelGuardian(a) || ghostPending || mask & bit != 0 || !_validTarget(h)) violations++;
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
        bool due = ghostPending && block.timestamp >= ghostProposedAt + DELAY;
        bool early = ghostPending && !due;
        try vault.finalizeRecovery() {
            if (!due) violations++;
            ghostMain = ghostTarget;
            modelUsedMain[ghostMain] = true;
            finalized++;
            finalizedAtOrAfterEta++;
            _clearPending();
        } catch {
            if (due) violations++; // liveness: a due proposal to a registered key always finalizes
            if (early) tooEarly++;
        }
    }

    /// @dev A valid main-key action at the current nonce: spend, cancel, rotate, SetGuardians or SetRecovery.
    function mainAction(uint8 actionSeed) external checked {
        uint256 n = vault.nonce();
        (bool found, uint256 k) = _keyIndex(vault.mainKeyHash());
        if (!found || n >= nonces) return;
        uint256 a = actionSeed % ACTIONS;
        uint8[5] memory kindOf = [uint8(0), 6, 2, 5, 4];
        bytes memory p = fparams[k][n][a];
        uint256 before = address(vault).balance;
        bool wasPending = ghostPending;
        bool rotateBack = a == ROTATE && modelUsedMain[abi.decode(p, (bytes32))];
        try vault.execute(kindOf[a], p, pk[k], sigs[k][n][a]) {
            if (a == SPEND) {
                ghostSpent += spendAmount;
                spent++;
                return; // a spend leaves recovery state alone
            }
            if (a == CANCEL) {
                cancelled++;
            } else if (a == ROTATE) {
                if (rotateBack) violations++; // an earlier main key must never come back
                ghostMain = abi.decode(p, (bytes32));
                modelUsedMain[ghostMain] = true;
                rotated++;
            } else if (a == SET_GUARDIANS) {
                modelGuardians = abi.decode(p, (address[3]));
                guardiansSet++;
            } else {
                modelRecTree = n + 1; // the key installed at nonce n
                recoverySet++;
            }
            if (wasPending && a != CANCEL) clearedWhilePending++;
            _clearPending(); // every one of these clears recovery
        } catch {
            // Only a spend may fail (insufficient balance), or a rotation back to an earlier main key (KeyAlreadyUsed);
            // the other actions are always valid here.
            if (rotateBack) {
                rotateBackRefused++;
            } else if (a != SPEND || before >= spendAmount) {
                violations++;
            }
        }
    }

    /// @dev Spends that must fail: 0 a non-current key's valid signature, 1 tampered signature, 2 next nonce's
    /// signature, 3 altered amount, 4 truncated signature.
    function badSpend(uint8 mode, uint16 bit) external checked {
        uint256 n = vault.nonce();
        (bool found, uint256 k) = _keyIndex(vault.mainKeyHash());
        if (!found || n >= nonces) return;
        mode = mode % 5;
        bytes memory p = fparams[k][n][SPEND];
        bytes memory s = sigs[k][n][SPEND];
        bytes memory key = pk[k];
        if (mode == 0) {
            uint256 other = (k + 1 + (bit % 2)) % 3;
            s = sigs[other][n][SPEND];
            key = pk[other];
        } else if (mode == 1) {
            s = bytes.concat(s);
            uint256 b = bit % (s.length * 8);
            s[b / 8] = s[b / 8] ^ bytes1(uint8(1) << uint8(b % 8));
        } else if (mode == 2) {
            if (n + 1 >= nonces) return;
            s = sigs[k][n + 1][SPEND];
        } else if (mode == 3) {
            p = abi.encode(FIX_ALICE, spendAmount * 100);
        } else {
            bytes memory t = new bytes(s.length - 1 - (bit % 64));
            for (uint256 i; i < t.length; ++i) {
                t[i] = s[i];
            }
            s = t;
        }
        try vault.execute(0, p, key, s) {
            violations++;
        } catch {}
    }

    receive() external payable {}
}

contract VexV2InvariantTest is Test, MlDsaFixtures {
    uint256 constant START = 10 ether;

    VexV2 vault;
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
        for (uint256 i; i < 3; ++i) {
            ml.register(pks[i]);
        }

        uint32[] memory leaves = new uint32[](12);
        for (uint32 i; i < 12; ++i) {
            leaves[i] = i;
        }
        SparseWotsTree rec = new SparseWotsTree(keccak256("invariant recovery seed"), leaves);

        address[3] memory g = [FIX_G1, FIX_G2, FIX_G3];
        deployCodeTo(
            "VexV2.sol:VexV2",
            abi.encode(address(ml), address(wots), t[0], rec.pubSeed(), rec.root(), g),
            FIX_VAULT
        );
        vault = VexV2(payable(FIX_VAULT));
        vm.deal(address(vault), START);

        handler = new RecoveryHandler(vault, ml, rec, t, pks);
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](12);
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
        sel[10] = RecoveryHandler.propose.selector; // so do proposals and main-key actions while pending
        sel[11] = RecoveryHandler.finalize.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 50
    function invariant_mainKeyOnlyChangesLegitimately() public view {
        assertEq(handler.violations(), 0, "model violations");
        assertEq(vault.mainKeyHash(), handler.ghostMain(), "main key");
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 50
    function invariant_balanceOnlyDropsWithValidSpend() public view {
        assertEq(address(vault).balance, START + handler.ghostDeposits() - handler.ghostSpent(), "balance");
        assertEq(handler.violations(), 0, "model violations");
    }

    /// @dev Coverage of each run (shown with -vv): the paths the model checks were actually taken.
    function afterInvariant() external view {
        assertGt(handler.calls(), 0);
        console2.log(
            string.concat(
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
                    vm.toString(handler.cancelled())
                ),
                string.concat(
                    " rotated=",
                    vm.toString(handler.rotated()),
                    " guardiansSet=",
                    vm.toString(handler.guardiansSet()),
                    " recoverySet=",
                    vm.toString(handler.recoverySet()),
                    " clearedWhilePending=",
                    vm.toString(handler.clearedWhilePending()),
                    " spent=",
                    vm.toString(handler.spent())
                )
            )
        );
    }
}
