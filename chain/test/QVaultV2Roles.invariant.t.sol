// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {QVaultV2} from "../src/QVaultV2.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {MlDsaFixtures} from "./utils/MlDsaFixtures.sol";
import {MockERC20} from "./mocks/MockERC20.sol";

/// @notice Drives QVaultV2's roles with random sequences of: daily-key spends and agent spends (from the role, from
/// another role, from a stranger; own and other tokens; listed, unlisted, zero and vault recipients; amounts around
/// the limits), time warps across UTC days and past an agent's expiry, sentinel freezes (and refused ones), guardian
/// recovery (propose, finalize, also while frozen), deposits, and main-key actions from
/// test/vectors/v2-roles-invariant-fixtures.json: TransferETH, TransferERC20, Migrate, Unfreeze, four SetDailyKey
/// policies (D1, D1 lower, D2, disabled), three SetAgent policies (A1 on TOKEN, A1 on ETH, A2 on ETH with a short
/// expiry) and two RevokeAgent.
///
/// The handler keeps its own model (policies decoded from the signed params, spent per (role address, token, day),
/// frozen flag, main key, pending recovery, balances) and predicts the exact outcome of every call: success, or the
/// exact revert data in the documented check order. Every disagreement counts in `violations`. On top of that:
///   - `overLimit`: a successful role spend that brings the model's (role, token, day) total above the limit in force
///     at the time of the spend;
///   - `frozenLeaks`: a call that starts on a frozen vault and ends with less ETH or TOKEN in the vault;
///   - liveness: a due recovery proposal finalizes, frozen or not (`finalizedWhileFrozen` counts those).
contract RolesHandler is Test, MlDsaFixtures {
    uint256 public constant DELAY = 48 hours;
    address public constant ETH = address(0);
    address public constant STRANGER = address(0xBAD);

    // Fixture action indices (make-v2-fixtures.mjs ROLES_ACTIONS).
    uint256 internal constant A_ETH = 0;
    uint256 internal constant A_ERC20 = 1;
    uint256 internal constant A_MIGRATE = 2;
    uint256 internal constant A_UNFREEZE = 3;
    uint256 internal constant A_DAILY_FIRST = 4; // 4-7: SetDailyKey
    uint256 internal constant A_AGENT_FIRST = 8; // 8-10: SetAgent
    uint256 internal constant A_REVOKE_FIRST = 11; // 11-12: RevokeAgent

    QVaultV2 public immutable vault;
    MockERC20 public immutable token;
    bytes[2] internal pk; // main, next
    bytes32[2] public keyHash;
    uint256 public immutable firstNonce;
    uint256 public immutable nonces;
    uint256 public immutable actions;
    uint8[] internal kinds;
    bytes[] internal params;
    bytes[] internal sigs;
    address[3] internal recipients = [FIX_ALICE, FIX_BOB, FIX_CAROL];

    // ---- model
    bool public mFrozen;
    uint256 public mKey; // index into pk / keyHash
    address public mDailyKey;
    address[] internal mDailyTokens;
    mapping(address token => uint256) public mDailyLimit;

    struct MAgent {
        bool active;
        address token;
        uint256 limit;
        uint64 expiry;
        address[] recipients;
    }
    mapping(address agent => MAgent) internal mAgent;
    address[] internal mAgentList; // agents the model has seen set (active or not)
    mapping(address role => mapping(address token => mapping(uint256 day => uint256))) public mSpent;
    bool public mPending;
    uint256 public mEta;
    uint256 public mTarget;
    uint256 public ethIn;
    uint256 public ethOut;
    uint256 public tokIn;
    uint256 public tokOut;

    // ---- property counters (must stay 0)
    uint256 public violations;
    uint256 public overLimit;
    uint256 public frozenLeaks;

    // ---- coverage counters
    uint256 public calls;
    uint256 public dailyOk;
    uint256 public agentOk;
    uint256 public roleOverLimitRefused;
    uint256 public roleFrozenRefused;
    uint256 public agentExpiredRefused;
    uint256 public agentWrongTokenRefused;
    uint256 public agentRecipientRefused;
    uint256 public notRoleRefused;
    uint256 public mainSpends;
    uint256 public mainFrozenRefused;
    uint256 public migrated;
    uint256 public freezes;
    uint256 public unfreezes;
    uint256 public dailySets;
    uint256 public agentSets;
    uint256 public sameRoleResets; // SetDailyKey / SetAgent of the address already in place, with spends today
    uint256 public revokes;
    uint256 public finalized;
    uint256 public finalizedWhileFrozen;
    uint256 public dayChanges;

    constructor(QVaultV2 v, MockERC20 t, bytes[2] memory pks) {
        vault = v;
        token = t;
        for (uint256 i; i < 2; ++i) {
            pk[i] = pks[i];
            keyHash[i] = keccak256(pks[i]);
        }
        string memory j = vm.readFile(ROLES_INV_FIXTURES);
        firstNonce = vm.parseJsonUint(j, ".firstNonce");
        nonces = vm.parseJsonUint(j, ".nonces");
        actions = vm.parseJsonUint(j, ".actions");
        uint256[] memory k = vm.parseJsonUintArray(j, ".kinds");
        params = vm.parseJsonBytesArray(j, ".params");
        sigs = vm.parseJsonBytesArray(j, ".sigs");
        require(actions == 13 && k.length == 2 * nonces * actions, "fixture layout");
        require(params.length == k.length && sigs.length == k.length, "fixture layout");
        uint8[13] memory expected = [uint8(0), 1, 3, 11, 7, 7, 7, 7, 8, 8, 8, 9, 9];
        for (uint256 i; i < k.length; ++i) {
            require(k[i] == expected[i % actions], "fixture kind");
            kinds.push(uint8(k[i]));
        }
        mFrozen = v.frozen();
        // The test's setUp executed the setup actions (sentinel, then these policies): the model starts from them.
        uint256[] memory setupActions = vm.parseJsonUintArray(j, ".setupActions");
        require(firstNonce == 1 + setupActions.length && v.nonce() == firstNonce, "setup");
        for (uint256 i; i < setupActions.length; ++i) {
            _apply(setupActions[i], params[setupActions[i]]);
        }
        dailySets = 0;
        agentSets = 0;
    }

    // ------------------------------------------------------------------ helpers

    function _day() internal view returns (uint256) {
        return vm.getBlockTimestamp() / 1 days;
    }

    function _now() internal view returns (uint256) {
        return vm.getBlockTimestamp();
    }

    function _bal(address tk) internal view returns (uint256) {
        return tk == ETH ? address(vault).balance : token.balanceOf(address(vault));
    }

    function _err(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    function _overLimitErr(uint256 remaining) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(QVaultV2.OverLimit.selector, remaining);
    }

    function _activeAgents() internal view returns (uint256 n) {
        for (uint256 i; i < mAgentList.length; ++i) {
            if (mAgent[mAgentList[i]].active) ++n;
        }
    }

    function _listed(address[] memory list, address a) internal pure returns (bool) {
        for (uint256 i; i < list.length; ++i) {
            if (list[i] == a) return true;
        }
        return false;
    }

    function _pickTo(uint8 seed) internal view returns (address) {
        uint256 s = seed % 10;
        if (s < 7) return recipients[s % 3];
        if (s < 8) return address(vault);
        if (s < 9) return address(0);
        return STRANGER;
    }

    /// @dev Records an outcome mismatch: `expected` empty = success expected.
    function _expect(bool ok, bytes memory got, bytes memory expected) internal returns (bool match_) {
        match_ = ok ? expected.length == 0 : keccak256(got) == keccak256(expected) && expected.length != 0;
        if (!match_) violations++;
    }

    /// @dev After every call: the vault's state equals the model's; a call that started frozen moved nothing out.
    modifier checked() {
        calls++;
        bool frozenBefore = vault.frozen();
        uint256 ethBefore = address(vault).balance;
        uint256 tokBefore = token.balanceOf(address(vault));
        _;
        if (frozenBefore && (address(vault).balance < ethBefore || token.balanceOf(address(vault)) < tokBefore)) {
            frozenLeaks++;
        }
        if (vault.frozen() != mFrozen) violations++;
        if (vault.mainKeyHash() != keyHash[mKey]) violations++;
        if (vault.dailyKey() != mDailyKey) violations++;
        uint256 d = _day();
        if (vault.dailySpent(ETH) != mSpent[mDailyKey][ETH][d]) violations++;
        if (vault.dailySpent(address(token)) != mSpent[mDailyKey][address(token)][d]) violations++;
        if (
            vault.dailyLimit(ETH) != mDailyLimit[ETH] || vault.dailyLimit(address(token)) != mDailyLimit[address(token)]
        ) {
            violations++;
        }
        address[] memory listed = vault.agents();
        if (listed.length != _activeAgents()) violations++;
        for (uint256 i; i < mAgentList.length; ++i) {
            address a = mAgentList[i];
            MAgent storage m = mAgent[a];
            if (_listed(listed, a) != m.active) violations++;
            (address t, uint256 l, uint64 e, address[] memory r) = vault.agentPolicy(a);
            if (m.active) {
                if (t != m.token || l != m.limit || e != m.expiry) violations++;
                if (keccak256(abi.encode(r)) != keccak256(abi.encode(m.recipients))) violations++;
                if (vault.agentSpent(a) != mSpent[a][m.token][d]) violations++;
            } else if (l != 0 || e != 0 || r.length != 0 || vault.agentSpent(a) != 0) {
                violations++;
            }
        }
    }

    // ------------------------------------------------------------------ role spends

    /// @dev One role spend: who is booked (the role in force), who calls, and the model's view before the call.
    struct Spend {
        address role;
        address caller;
        address tk;
        address to;
        uint256 amount;
        uint256 limit;
        uint256 spent; // the model's (role, token, day) total before the call
        uint256 day;
        uint256 before; // vault balance of tk before the call
    }

    function dailySpend(uint8 callerSeed, bool useToken, uint8 toSeed, uint256 amountSeed) external checked {
        Spend memory x;
        x.role = mDailyKey;
        uint256 c = callerSeed % 8;
        if (c < 5) x.caller = x.role == address(0) ? FIX_D1 : x.role;
        else if (c == 5) x.caller = x.role == FIX_D1 ? FIX_D2 : FIX_D1;
        else if (c == 6) x.caller = FIX_A1;
        else x.caller = STRANGER;
        x.tk = useToken ? address(token) : ETH;
        x.to = _pickTo(toSeed);
        x.limit = mDailyLimit[x.tk];
        x.day = _day();
        x.spent = mSpent[x.role][x.tk][x.day];
        x.amount = _amount(amountSeed, x.limit, x.spent);
        x.before = _bal(x.tk);

        bytes memory want;
        if (mFrozen) want = _err(QVaultV2.Frozen.selector);
        else if (x.role == address(0) || x.caller != x.role) want = _err(QVaultV2.NotDailyKey.selector);
        else if (x.amount == 0) want = _err(QVaultV2.BadPolicy.selector);
        else if (x.to == address(0) || x.to == address(vault)) want = _err(QVaultV2.BadRecipient.selector);
        else if (x.limit == 0) want = abi.encodeWithSelector(QVaultV2.NoLimit.selector, x.tk);
        else if (x.spent + x.amount > x.limit) want = _overLimitErr(x.spent < x.limit ? x.limit - x.spent : 0);
        else if (x.before < x.amount) want = _err(QVaultV2.TransferFailed.selector);

        vm.prank(x.caller);
        try vault.dailySpend(x.tk, x.to, x.amount) {
            _expect(true, "", want);
            _spent(x);
            dailyOk++;
        } catch (bytes memory e) {
            _expect(false, e, want);
            _countRefusal(want);
        }
    }

    function agentSpend(uint8 callerSeed, uint8 tokenSeed, uint8 toSeed, uint256 amountSeed) external checked {
        Spend memory x;
        uint256 c = callerSeed % 8;
        x.caller = c < 4 ? FIX_A1 : c < 7 ? FIX_A2 : (callerSeed & 8 == 0 ? FIX_D1 : STRANGER);
        x.role = x.caller;
        MAgent storage m = mAgent[x.caller];
        x.tk = tokenSeed % 4 != 0 ? m.token : (m.token == ETH ? address(token) : ETH);
        x.to = _pickTo(toSeed);
        x.limit = m.limit;
        x.day = _day();
        x.spent = mSpent[x.role][x.tk][x.day];
        x.amount = _amount(amountSeed, x.limit, x.spent);
        x.before = _bal(x.tk);

        bytes memory want;
        if (mFrozen) want = _err(QVaultV2.Frozen.selector);
        else if (!m.active) want = _err(QVaultV2.NotAgent.selector);
        else if (x.amount == 0) want = _err(QVaultV2.BadPolicy.selector);
        else if (x.to == address(0) || x.to == address(vault)) want = _err(QVaultV2.BadRecipient.selector);
        else if (_now() >= m.expiry) want = _err(QVaultV2.AgentExpired.selector);
        else if (x.tk != m.token) want = _err(QVaultV2.WrongToken.selector);
        else if (!_listed(m.recipients, x.to)) want = _err(QVaultV2.RecipientNotAllowed.selector);
        else if (x.spent + x.amount > x.limit) want = _overLimitErr(x.spent < x.limit ? x.limit - x.spent : 0);
        else if (x.before < x.amount) want = _err(QVaultV2.TransferFailed.selector);

        vm.prank(x.caller);
        try vault.agentSpend(x.tk, x.to, x.amount) {
            _expect(true, "", want);
            _spent(x);
            agentOk++;
        } catch (bytes memory e) {
            _expect(false, e, want);
            _countRefusal(want);
        }
    }

    /// @dev A quarter of the amounts is exactly what is left today, a quarter one wei more (the edges of the limit);
    /// the rest is random up to 60% of the limit (so a second spend of the day often goes over).
    function _amount(uint256 seed, uint256 limit, uint256 spent) internal pure returns (uint256) {
        uint256 left = spent < limit ? limit - spent : 0;
        if (seed % 4 == 0) return left;
        if (seed % 4 == 1) return left + 1;
        return bound(seed >> 2, 0, (limit == 0 ? 1 ether : limit) * 3 / 5);
    }

    /// @dev Books a role spend that went through (predicted or not): the property is checked on what happened.
    function _spent(Spend memory x) internal {
        if (x.before - _bal(x.tk) != x.amount) violations++;
        mSpent[x.role][x.tk][x.day] = x.spent + x.amount;
        if (x.spent + x.amount > x.limit) overLimit++; // the (role, token, day) total vs the limit in force now
        if (x.tk == ETH) ethOut += x.amount;
        else tokOut += x.amount;
    }

    function _countRefusal(bytes memory want) internal {
        if (want.length < 4) return;
        bytes4 s = bytes4(want);
        if (s == QVaultV2.OverLimit.selector) roleOverLimitRefused++;
        else if (s == QVaultV2.Frozen.selector) roleFrozenRefused++;
        else if (s == QVaultV2.AgentExpired.selector) agentExpiredRefused++;
        else if (s == QVaultV2.WrongToken.selector) agentWrongTokenRefused++;
        else if (s == QVaultV2.RecipientNotAllowed.selector) agentRecipientRefused++;
        else if (s == QVaultV2.NotAgent.selector || s == QVaultV2.NotDailyKey.selector) notRoleRefused++;
    }

    // ------------------------------------------------------------------ sentinel, time, deposits

    /// @dev The sentinel freezes in a third of the calls, while a main-key fixture is left to unfreeze with (a vault
    /// frozen for the rest of the run would only repeat the frozen refusals); otherwise a stranger tries and must fail.
    function freeze(uint8 seed) external checked {
        bool bySentinel = seed % 3 == 0 && vault.nonce() + 1 < firstNonce + nonces;
        address caller = bySentinel ? FIX_S1 : STRANGER;
        vm.prank(caller);
        try vault.freeze() {
            if (_expect(true, "", bySentinel ? bytes("") : _err(QVaultV2.NotSentinel.selector))) {
                mFrozen = true;
                freezes++;
            }
        } catch (bytes memory e) {
            _expect(false, e, bySentinel ? bytes("") : _err(QVaultV2.NotSentinel.selector));
        }
    }

    /// @dev Mostly a random step of up to 36 hours; one in eight lands exactly on the next UTC day boundary or the
    /// second before it, one in eight exactly on the nearest active agent's expiry (if within 3 days) or the second
    /// before it (edges of the rules).
    function warp(uint32 secs) external checked {
        uint256 d = _day();
        uint256 t = _now();
        uint256 mode = secs % 16;
        uint256 to = t + bound(secs >> 4, 0, 36 hours);
        if (mode < 2) {
            to = (d + 1) * 1 days - (mode == 1 ? 1 : 0);
        } else if (mode < 4) {
            uint256 next = type(uint256).max;
            for (uint256 i; i < mAgentList.length; ++i) {
                MAgent storage m = mAgent[mAgentList[i]];
                if (m.active && m.expiry > t + 1 && m.expiry < next) next = m.expiry;
            }
            if (next <= t + 3 days) to = next - (mode == 3 ? 1 : 0);
        }
        vm.warp(to);
        if (_day() != d) dayChanges++;
    }

    function deposit(uint64 ethAmount, uint96 tokAmount) external checked {
        uint256 e = bound(ethAmount, 0, 2 ether);
        uint256 t = bound(tokAmount, 0, 100e18);
        vm.deal(address(this), e);
        (bool ok,) = address(vault).call{value: e}("");
        if (!ok) violations++;
        token.mint(address(vault), t);
        ethIn += e;
        tokIn += t;
    }

    // ------------------------------------------------------------------ recovery (guardians)

    /// @dev G1 and G2 approve the other main key; the second approval creates the proposal (frozen or not).
    function propose() external checked {
        if (mPending) return;
        bytes32 h = keyHash[1 - mKey];
        vm.prank(FIX_G1);
        try vault.approveRecovery(h) {}
        catch {
            violations++;
        }
        vm.prank(FIX_G2);
        try vault.approveRecovery(h) {
            mPending = true;
            mEta = _now() + DELAY;
            mTarget = 1 - mKey;
        } catch {
            violations++;
        }
    }

    /// @dev Liveness: a due proposal always finalizes, also while frozen (and finalize does not unfreeze).
    function finalize() external checked {
        bool due = mPending && _now() >= mEta;
        try vault.finalizeRecovery() {
            if (!due) {
                violations++;
                return;
            }
            if (mFrozen) finalizedWhileFrozen++;
            mKey = mTarget;
            mPending = false;
            finalized++;
        } catch {
            if (due) violations++;
        }
    }

    // ------------------------------------------------------------------ main key

    function mainAction(uint8 actionSeed) external checked {
        uint256 n = vault.nonce();
        if (n < firstNonce || n >= firstNonce + nonces) return; // fixtures used up
        uint256 a = actionSeed % actions;
        if (mFrozen && actionSeed & 1 == 0) a = A_UNFREEZE; // so frozen stretches end while nonces last
        if (a == A_MIGRATE && actionSeed >= 128) a = A_ETH; // Migrate (drains everything) half as often
        uint256 idx = (mKey * nonces + n - firstNonce) * actions + a;
        bytes memory p = params[idx];
        uint8 kind = kinds[idx];

        bytes memory want;
        uint256 outEth;
        uint256 outTok;
        if (a == A_ETH || a == A_ERC20 || a == A_MIGRATE) {
            if (mFrozen) {
                want = _err(QVaultV2.Frozen.selector);
            } else if (a == A_ETH) {
                (, outEth) = abi.decode(p, (address, uint256));
                if (address(vault).balance < outEth) want = _err(QVaultV2.TransferFailed.selector);
            } else if (a == A_ERC20) {
                (,, outTok) = abi.decode(p, (address, address, uint256));
                if (token.balanceOf(address(vault)) < outTok) want = _err(QVaultV2.TransferFailed.selector);
            } else {
                (outEth, outTok) = (address(vault).balance, token.balanceOf(address(vault)));
            }
        } else if (a >= A_AGENT_FIRST && a < A_REVOKE_FIRST) {
            (address agent,,,, uint64 expiry) = abi.decode(p, (address, address, address[], uint256, uint64));
            if (expiry <= _now()) want = _err(QVaultV2.BadPolicy.selector);
            else if (!mAgent[agent].active && _activeAgents() >= 8) want = _err(QVaultV2.TooManyAgents.selector);
        } else if (a >= A_REVOKE_FIRST) {
            if (!mAgent[abi.decode(p, (address))].active) want = _err(QVaultV2.NotAgent.selector);
        }

        uint256 ethBefore = address(vault).balance;
        uint256 tokBefore = token.balanceOf(address(vault));
        try vault.execute(kind, p, pk[mKey], sigs[idx]) {
            if (!_expect(true, "", want)) return;
            if (vault.nonce() != n + 1) violations++;
            if (ethBefore - address(vault).balance != outEth || tokBefore - token.balanceOf(address(vault)) != outTok) {
                violations++;
            }
            ethOut += outEth;
            tokOut += outTok;
            _apply(a, p);
        } catch (bytes memory e) {
            _expect(false, e, want);
            if (vault.nonce() != n) violations++;
            if (bytes4(want) == QVaultV2.Frozen.selector) mainFrozenRefused++;
        }
    }

    function _apply(uint256 a, bytes memory p) internal {
        uint256 d = _day();
        if (a <= A_ERC20) {
            mainSpends++;
        } else if (a == A_MIGRATE) {
            migrated++;
        } else if (a == A_UNFREEZE) {
            mFrozen = false;
            unfreezes++;
        } else if (a < A_AGENT_FIRST) {
            (address key, address[] memory tks, uint256[] memory lims) = abi.decode(p, (address, address[], uint256[]));
            if (
                key != address(0) && key == mDailyKey
                    && (mSpent[key][ETH][d] != 0 || mSpent[key][address(token)][d] != 0)
            ) {
                sameRoleResets++;
            }
            for (uint256 i; i < mDailyTokens.length; ++i) {
                delete mDailyLimit[mDailyTokens[i]];
            }
            delete mDailyTokens;
            for (uint256 i; i < tks.length; ++i) {
                mDailyLimit[tks[i]] = lims[i];
                mDailyTokens.push(tks[i]);
            }
            mDailyKey = key;
            dailySets++;
        } else if (a < A_REVOKE_FIRST) {
            (address agent, address tk, address[] memory r, uint256 limit, uint64 expiry) =
                abi.decode(p, (address, address, address[], uint256, uint64));
            MAgent storage m = mAgent[agent];
            if (!_listed(mAgentList, agent)) mAgentList.push(agent);
            if (m.active && (mSpent[agent][ETH][d] != 0 || mSpent[agent][address(token)][d] != 0)) sameRoleResets++;
            m.active = true;
            m.token = tk;
            m.limit = limit;
            m.expiry = expiry;
            m.recipients = r;
            agentSets++;
        } else {
            MAgent storage m = mAgent[abi.decode(p, (address))];
            m.active = false;
            m.token = address(0);
            m.limit = 0;
            m.expiry = 0;
            delete m.recipients;
            revokes++;
        }
    }

    receive() external payable {}
}

contract QVaultV2RolesInvariantTest is Test, MlDsaFixtures {
    uint256 constant START_ETH = 10 ether;
    uint256 constant START_TOK = 200e18;

    QVaultV2 vault;
    MockERC20 token;
    RolesHandler handler;

    function setUp() public {
        vm.chainId(FIX_CHAIN_ID);
        vm.warp(1_700_000_000);
        MlDsa65Verifier ml = new MlDsa65Verifier();
        WotsMerkleVerifier wots = new WotsMerkleVerifier();
        bytes[2] memory pks;
        bytes32 hMain;
        bytes32 hNext;
        (pks[0], hMain) = _fixtureKey("main");
        (pks[1], hNext) = _fixtureKey("next");
        ml.register(pks[0]);
        ml.register(pks[1]);

        uint32[] memory leaves = new uint32[](1);
        SparseWotsTree rec = new SparseWotsTree(keccak256("roles invariant recovery seed"), leaves);
        address[3] memory g = [FIX_G1, FIX_G2, FIX_G3];
        deployCodeTo(
            "QVaultV2.sol:QVaultV2",
            abi.encode(address(ml), address(wots), hMain, rec.pubSeed(), rec.root(), g),
            FIX_VAULT
        );
        vault = QVaultV2(payable(FIX_VAULT));
        vm.deal(address(vault), START_ETH);
        vm.etch(FIX_TOKEN, address(new MockERC20()).code);
        token = MockERC20(FIX_TOKEN);
        token.mint(address(vault), START_TOK);

        // Setup actions (main key, nonces 0-3): sentinel S1, daily key D1, agents A1 (TOKEN) and A2 (ETH).
        string memory j = vm.readFile(ROLES_INV_FIXTURES);
        for (uint256 i; i < 4; ++i) {
            string memory c = string.concat(".setup[", vm.toString(i), "]");
            uint8 kind = uint8(vm.parseJsonUint(j, string.concat(c, ".kind")));
            bytes memory p = vm.parseJsonBytes(j, string.concat(c, ".params"));
            assertEq(vm.parseJsonUint(j, string.concat(c, ".nonce")), i, "setup nonce");
            assertEq(vm.parseJsonBytes32(j, string.concat(c, ".digest")), vault.digest(kind, p), "setup digest drift");
            vault.execute(kind, p, pks[0], vm.parseJsonBytes(j, string.concat(c, ".sig")));
        }
        assertEq(vault.sentinel(), FIX_S1);
        assertEq(vault.dailyKey(), FIX_D1);
        assertEq(vault.agents().length, 2);

        handler = new RolesHandler(vault, token, pks);
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](15);
        sel[0] = RolesHandler.dailySpend.selector;
        sel[1] = RolesHandler.dailySpend.selector;
        sel[2] = RolesHandler.dailySpend.selector;
        sel[3] = RolesHandler.agentSpend.selector;
        sel[4] = RolesHandler.agentSpend.selector;
        sel[5] = RolesHandler.agentSpend.selector;
        sel[6] = RolesHandler.agentSpend.selector;
        sel[7] = RolesHandler.mainAction.selector;
        sel[8] = RolesHandler.mainAction.selector;
        sel[9] = RolesHandler.warp.selector;
        sel[10] = RolesHandler.warp.selector;
        sel[11] = RolesHandler.freeze.selector;
        sel[12] = RolesHandler.deposit.selector;
        sel[13] = RolesHandler.propose.selector;
        sel[14] = RolesHandler.finalize.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 100
    function invariant_modelHolds() public view {
        assertEq(handler.violations(), 0, "model violations");
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 100
    function invariant_roleSpendsWithinDailyLimit() public view {
        assertEq(handler.overLimit(), 0, "a (role, token, day) total exceeded its limit");
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 100
    function invariant_frozenVaultNeverLoses() public view {
        assertEq(handler.frozenLeaks(), 0, "funds left a frozen vault");
        assertEq(vault.frozen(), handler.mFrozen(), "frozen");
    }

    /// forge-config: default.invariant.runs = 128
    /// forge-config: default.invariant.depth = 100
    function invariant_balancesMatchAccounting() public view {
        assertEq(address(vault).balance, START_ETH + handler.ethIn() - handler.ethOut(), "ETH");
        assertEq(token.balanceOf(address(vault)), START_TOK + handler.tokIn() - handler.tokOut(), "TOKEN");
    }

    /// @dev Coverage of each run (shown with -vv): the paths the properties are about were actually taken.
    function afterInvariant() external view {
        assertGt(handler.calls(), 0);
        console2.log(
            string.concat(
                string.concat(
                    "coverage dailyOk=",
                    vm.toString(handler.dailyOk()),
                    " agentOk=",
                    vm.toString(handler.agentOk()),
                    " overLimitRefused=",
                    vm.toString(handler.roleOverLimitRefused()),
                    " roleFrozenRefused=",
                    vm.toString(handler.roleFrozenRefused()),
                    " expiredRefused=",
                    vm.toString(handler.agentExpiredRefused()),
                    " wrongToken=",
                    vm.toString(handler.agentWrongTokenRefused()),
                    " recipientRefused=",
                    vm.toString(handler.agentRecipientRefused()),
                    " notRole=",
                    vm.toString(handler.notRoleRefused())
                ),
                string.concat(
                    " mainSpends=",
                    vm.toString(handler.mainSpends()),
                    " mainFrozenRefused=",
                    vm.toString(handler.mainFrozenRefused()),
                    " migrated=",
                    vm.toString(handler.migrated()),
                    " freezes=",
                    vm.toString(handler.freezes()),
                    " unfreezes=",
                    vm.toString(handler.unfreezes()),
                    " dailySets=",
                    vm.toString(handler.dailySets()),
                    " agentSets=",
                    vm.toString(handler.agentSets())
                ),
                string.concat(
                    " sameRoleResets=",
                    vm.toString(handler.sameRoleResets()),
                    " revokes=",
                    vm.toString(handler.revokes()),
                    " finalized=",
                    vm.toString(handler.finalized()),
                    " finalizedWhileFrozen=",
                    vm.toString(handler.finalizedWhileFrozen()),
                    " dayChanges=",
                    vm.toString(handler.dayChanges())
                )
            )
        );
    }
}
