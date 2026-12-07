// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {VexV2} from "../src/VexV2.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {SparseWotsTree} from "./utils/SparseWotsTree.sol";
import {AcceptRegisteredMlDsa} from "./mocks/AcceptRegisteredMlDsa.sol";
import {MockERC20} from "./mocks/MockERC20.sol";

/// @notice Drives VexV2's roles with random sequences of: daily-key spends and agent spends (from the role, from
/// another role, from a stranger; own and other tokens; listed, unlisted, zero and vault recipients; amounts around
/// the limits), time warps across UTC days and onto an agent's expiry, sentinel freezes (and refused ones), guardian
/// recovery (propose, finalize, also while frozen), deposits, and main-key actions built on the fly: TransferETH,
/// TransferERC20, Migrate, Unfreeze, random SetDailyKey policies (D1, D2, disabled, refused ones), random SetAgent
/// policies over a pool of ten agent addresses (so the list of eight fills up, a ninth is refused TooManyAgents and
/// revokes swap-and-pop on a full list; random token, recipients, limit and expiry, refused ones included) and
/// RevokeAgent. While the vault is frozen, half of the main-key actions are spends (which must be refused Frozen).
///
/// The roles invariant is not about ML-DSA: the vault runs on AcceptRegisteredMlDsa (test only), which accepts any
/// 3309-byte signature for a registered key, so the handler can issue unlimited main-key actions. Signature binding
/// is covered on the real verifier by VexV2Test and the stage-2 invariant (VexV2InvariantTest).
///
/// The handler keeps its own model (daily-key and agent policies, the agent list in the vault's own swap-and-pop
/// order, spent per (role address, token, day), frozen flag, main key, pending recovery, balances) and predicts the
/// exact outcome of every call: success, or the exact revert data in the documented check order. Every disagreement
/// counts in `violations`. On top of that:
///   - `overLimit`: a successful role spend that brings the model's (role, token, day) total above the limit in force
///     at the time of the spend;
///   - `frozenLeaks`: a call that starts on a frozen vault and ends with less ETH or TOKEN in the vault;
///   - liveness: a due recovery proposal finalizes, frozen or not (`finalizedWhileFrozen` counts those).
contract RolesHandler is Test {
    uint256 public constant DELAY = 48 hours;
    uint256 public constant MAX_AGENTS = 8;
    uint256 public constant POOL = 10; // agent addresses the handler uses: two more than fit
    address public constant ETH = address(0);
    address public constant STRANGER = address(0xBAD);
    address public constant S1 = address(0x5E01);
    address public constant G1 = address(0x6001);
    address public constant G2 = address(0x6002);
    address public constant D1 = address(0xDA01);
    address public constant D2 = address(0xDA02);
    address public constant ALICE = address(0xA11CE);
    address public constant BOB = address(0xB0B);
    address public constant CAROL = address(0xCA01);
    address public constant NEW_VAULT = address(0x7100000000000000000000000000000000000004); // no code

    uint8 internal constant TRANSFER_ETH = 0;
    uint8 internal constant TRANSFER_ERC20 = 1;
    uint8 internal constant MIGRATE = 3;
    uint8 internal constant SET_DAILY_KEY = 7;
    uint8 internal constant SET_AGENT = 8;
    uint8 internal constant REVOKE_AGENT = 9;
    uint8 internal constant SET_SENTINEL = 10;
    uint8 internal constant UNFREEZE = 11;

    VexV2 public immutable vault;
    MockERC20 public immutable token;
    bytes[] internal pk; // the first main key, then the keys recovery moves to, in order (a key never comes back)
    bytes32[] public keyHash;
    bytes internal sig = new bytes(3309); // any 3309 bytes: the test verifier checks the key and the length only
    address[3] internal recipients = [ALICE, BOB, CAROL];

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
    address[] internal mOrder; // the vault's agent list, in its order (push on a new agent, swap-and-pop on revoke)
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
    uint256 public mainActions;
    uint256 public mainSpends;
    uint256 public mainFrozenRefused;
    uint256 public migrated;
    uint256 public freezes;
    uint256 public unfreezes;
    uint256 public dailySets;
    uint256 public agentSets;
    uint256 public badPolicyRefused;
    uint256 public tooManyAgentsRefused;
    uint256 public fullListRevokes; // RevokeAgent on a list of eight (swap-and-pop with the last place taken)
    uint256 public maxAgents; // longest agent list seen
    uint256 public sameRoleResets; // SetDailyKey / SetAgent of the address already in place, with spends today
    uint256 public revokes;
    uint256 public finalized;
    uint256 public finalizedWhileFrozen;
    uint256 public dayChanges;

    constructor(VexV2 v, MockERC20 t, bytes[] memory pks) {
        vault = v;
        token = t;
        for (uint256 i; i < pks.length; ++i) {
            pk.push(pks[i]);
            keyHash.push(keccak256(pks[i]));
        }
        // Every run starts with live roles: sentinel S1, daily key D1, agent 0 on TOKEN and agent 1 on ETH (expiring
        // in four days).
        uint256 t0 = vm.getBlockTimestamp();
        address[] memory dt = new address[](2);
        uint256[] memory dl = new uint256[](2);
        (dt[0], dt[1], dl[0], dl[1]) = (ETH, address(token), 1 ether, 50e18);
        address[] memory r0 = new address[](2);
        (r0[0], r0[1]) = (ALICE, BOB);
        address[] memory r1 = new address[](2);
        (r1[0], r1[1]) = (BOB, CAROL);
        _setup(SET_SENTINEL, abi.encode(S1));
        _setup(SET_DAILY_KEY, abi.encode(D1, dt, dl));
        _setup(SET_AGENT, abi.encode(_agentAt(0), address(token), r0, uint256(30e18), uint64(t0 + 1000 days)));
        _setup(SET_AGENT, abi.encode(_agentAt(1), ETH, r1, uint256(0.3 ether), uint64(t0 + 4 days)));
        require(vault.sentinel() == S1 && vault.dailyKey() == D1 && vault.agents().length == 2, "setup");
        dailySets = 0;
        agentSets = 0;
        maxAgents = 2;
    }

    function _setup(uint8 kind, bytes memory p) internal {
        vault.execute(kind, p, pk[0], sig);
        _apply(kind, p);
    }

    // ------------------------------------------------------------------ helpers

    function _agentAt(uint256 i) internal pure returns (address) {
        return address(uint160(0xA901 + i));
    }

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
        return abi.encodeWithSelector(VexV2.OverLimit.selector, remaining);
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

    /// @dev An independent random word per purpose from one fuzzed seed.
    function _rand(uint256 seed, uint256 salt) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, salt)));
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
        if (keccak256(abi.encode(vault.dailyTokens())) != keccak256(abi.encode(mDailyTokens))) violations++;
        uint256 d = _day();
        if (vault.dailySpent(ETH) != mSpent[mDailyKey][ETH][d]) violations++;
        if (vault.dailySpent(address(token)) != mSpent[mDailyKey][address(token)][d]) violations++;
        if (
            vault.dailyLimit(ETH) != mDailyLimit[ETH] || vault.dailyLimit(address(token)) != mDailyLimit[address(token)]
        ) {
            violations++;
        }
        // The list itself, in order: pushes and swap-and-pop revokes must match the model step for step.
        if (keccak256(abi.encode(vault.agents())) != keccak256(abi.encode(mOrder))) violations++;
        if (mOrder.length > maxAgents) maxAgents = mOrder.length;
        for (uint256 i; i < POOL; ++i) {
            address a = _agentAt(i);
            MAgent storage m = mAgent[a];
            (address t, uint256 l, uint64 e, address[] memory r) = vault.agentPolicy(a);
            if (m.active) {
                if (t != m.token || l != m.limit || e != m.expiry) violations++;
                if (keccak256(abi.encode(r)) != keccak256(abi.encode(m.recipients))) violations++;
                if (vault.agentSpent(a) != mSpent[a][m.token][d]) violations++;
            } else if (t != address(0) || l != 0 || e != 0 || r.length != 0 || vault.agentSpent(a) != 0) {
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
        if (c < 5) x.caller = x.role == address(0) ? D1 : x.role;
        else if (c == 5) x.caller = x.role == D1 ? D2 : D1;
        else if (c == 6) x.caller = _agentAt(0);
        else x.caller = STRANGER;
        x.tk = useToken ? address(token) : ETH;
        x.to = _pickTo(toSeed);
        x.limit = mDailyLimit[x.tk];
        x.day = _day();
        x.spent = mSpent[x.role][x.tk][x.day];
        x.amount = _amount(amountSeed, x.limit, x.spent);
        x.before = _bal(x.tk);

        bytes memory want;
        if (mFrozen) want = _err(VexV2.Frozen.selector);
        else if (x.role == address(0) || x.caller != x.role) want = _err(VexV2.NotDailyKey.selector);
        else if (x.amount == 0) want = _err(VexV2.BadPolicy.selector);
        else if (x.to == address(0) || x.to == address(vault)) want = _err(VexV2.BadRecipient.selector);
        else if (x.limit == 0) want = abi.encodeWithSelector(VexV2.NoLimit.selector, x.tk);
        else if (x.spent + x.amount > x.limit) want = _overLimitErr(x.spent < x.limit ? x.limit - x.spent : 0);
        else if (x.before < x.amount) want = _err(VexV2.TransferFailed.selector);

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

    /// @dev Callers: mostly an agent in the list, sometimes any pool address (revoked or never set), the daily key
    /// or a stranger.
    function agentSpend(uint8 callerSeed, uint8 tokenSeed, uint8 toSeed, uint256 amountSeed) external checked {
        Spend memory x;
        uint256 c = callerSeed % 16;
        if (c < 10 && mOrder.length != 0) x.caller = mOrder[(callerSeed >> 4) % mOrder.length];
        else if (c < 14) x.caller = _agentAt((callerSeed >> 4) % POOL);
        else x.caller = c == 14 ? D1 : STRANGER;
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
        if (mFrozen) want = _err(VexV2.Frozen.selector);
        else if (!m.active) want = _err(VexV2.NotAgent.selector);
        else if (x.amount == 0) want = _err(VexV2.BadPolicy.selector);
        else if (x.to == address(0) || x.to == address(vault)) want = _err(VexV2.BadRecipient.selector);
        else if (_now() >= m.expiry) want = _err(VexV2.AgentExpired.selector);
        else if (x.tk != m.token) want = _err(VexV2.WrongToken.selector);
        else if (!_listed(m.recipients, x.to)) want = _err(VexV2.RecipientNotAllowed.selector);
        else if (x.spent + x.amount > x.limit) want = _overLimitErr(x.spent < x.limit ? x.limit - x.spent : 0);
        else if (x.before < x.amount) want = _err(VexV2.TransferFailed.selector);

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
        if (s == VexV2.OverLimit.selector) roleOverLimitRefused++;
        else if (s == VexV2.Frozen.selector) roleFrozenRefused++;
        else if (s == VexV2.AgentExpired.selector) agentExpiredRefused++;
        else if (s == VexV2.WrongToken.selector) agentWrongTokenRefused++;
        else if (s == VexV2.RecipientNotAllowed.selector) agentRecipientRefused++;
        else if (s == VexV2.NotAgent.selector || s == VexV2.NotDailyKey.selector) notRoleRefused++;
    }

    // ------------------------------------------------------------------ sentinel, time, deposits

    /// @dev The sentinel freezes in a third of the calls; otherwise a stranger tries and must fail.
    function freeze(uint8 seed) external checked {
        bool bySentinel = seed % 3 == 0;
        bytes memory want = bySentinel ? bytes("") : _err(VexV2.NotSentinel.selector);
        vm.prank(bySentinel ? S1 : STRANGER);
        try vault.freeze() {
            if (_expect(true, "", want)) {
                mFrozen = true;
                freezes++;
            }
        } catch (bytes memory e) {
            _expect(false, e, want);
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
            for (uint256 i; i < mOrder.length; ++i) {
                uint256 e = mAgent[mOrder[i]].expiry;
                if (e > t + 1 && e < next) next = e;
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

    /// @dev G1 and G2 approve the next main key (never an earlier one: those can never come back); the second
    /// approval creates the proposal (frozen or not).
    function propose() external checked {
        if (mPending || mKey + 1 >= pk.length) return;
        bytes32 h = keyHash[mKey + 1];
        vm.prank(G1);
        try vault.approveRecovery(h) {}
        catch {
            violations++;
        }
        vm.prank(G2);
        try vault.approveRecovery(h) {
            mPending = true;
            mEta = _now() + DELAY;
            mTarget = mKey + 1;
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

    /// @dev One main-key action, built from the seeds. While frozen: a quarter Unfreeze, half a spend (refused
    /// Frozen), a quarter anything. Otherwise (out of 32): 3 TransferETH, 3 TransferERC20, 1 Migrate, 2 Unfreeze,
    /// 6 SetDailyKey, 12 SetAgent, 5 RevokeAgent.
    function mainAction(uint8 actionSeed, uint256 argSeed) external checked {
        argSeed = _rand(argSeed, actionSeed); // spread the fuzzer's edge values (0, 1, max) over every choice below
        uint8 kind;
        uint256 r = (actionSeed >> 2) % 32;
        if (mFrozen && actionSeed % 4 == 0) r = 7; // Unfreeze
        else if (mFrozen && actionSeed % 4 != 3) r = (argSeed >> 128) % 7; // a spend (Migrate one time in seven)

        bytes memory p;
        bytes memory want;
        uint256 outEth;
        uint256 outTok;
        if (r < 3) {
            kind = TRANSFER_ETH;
            outEth = bound(argSeed, 0, 1 ether);
            p = abi.encode(ALICE, outEth);
            if (mFrozen) want = _err(VexV2.Frozen.selector);
            else if (address(vault).balance < outEth) want = _err(VexV2.TransferFailed.selector);
        } else if (r < 6) {
            kind = TRANSFER_ERC20;
            outTok = bound(argSeed, 0, 40e18);
            p = abi.encode(address(token), ALICE, outTok);
            if (mFrozen) want = _err(VexV2.Frozen.selector);
            else if (token.balanceOf(address(vault)) < outTok) want = _err(VexV2.TransferFailed.selector);
        } else if (r < 7) {
            kind = MIGRATE;
            address[] memory tks = new address[](1);
            tks[0] = address(token);
            p = abi.encode(NEW_VAULT, tks);
            if (mFrozen) want = _err(VexV2.Frozen.selector);
            else (outEth, outTok) = (address(vault).balance, token.balanceOf(address(vault)));
        } else if (r < 9) {
            kind = UNFREEZE;
        } else if (r < 15) {
            kind = SET_DAILY_KEY;
            bool ok;
            (p, ok) = _dailyPolicy(argSeed);
            if (!ok) want = _err(VexV2.BadPolicy.selector);
        } else if (r < 27) {
            kind = SET_AGENT;
            bool ok;
            address agent;
            (p, agent, ok) = _agentPolicy(argSeed);
            if (!ok) want = _err(VexV2.BadPolicy.selector);
            else if (!mAgent[agent].active && mOrder.length >= MAX_AGENTS) want = _err(VexV2.TooManyAgents.selector);
        } else {
            kind = REVOKE_AGENT;
            address agent = argSeed % 2 == 0 && mOrder.length != 0
                ? mOrder[(argSeed >> 1) % mOrder.length]
                : _agentAt((argSeed >> 1) % POOL);
            p = abi.encode(agent);
            if (!mAgent[agent].active) want = _err(VexV2.NotAgent.selector);
            else if (mOrder.length == MAX_AGENTS) fullListRevokes++;
        }

        mainActions++;
        uint256 n = vault.nonce();
        uint256 ethBefore = address(vault).balance;
        uint256 tokBefore = token.balanceOf(address(vault));
        try vault.execute(kind, p, pk[mKey], sig) {
            if (!_expect(true, "", want)) return;
            if (vault.nonce() != n + 1) violations++;
            if (ethBefore - address(vault).balance != outEth || tokBefore - token.balanceOf(address(vault)) != outTok) {
                violations++;
            }
            ethOut += outEth;
            tokOut += outTok;
            _apply(kind, p);
        } catch (bytes memory e) {
            _expect(false, e, want);
            if (vault.nonce() != n) violations++;
            bytes4 s = bytes4(want);
            if (s == VexV2.Frozen.selector) mainFrozenRefused++;
            else if (s == VexV2.BadPolicy.selector) badPolicyRefused++;
            else if (s == VexV2.TooManyAgents.selector) tooManyAgentsRefused++;
        }
    }

    /// @dev SetDailyKey params: mostly D1 or D2 with ETH and/or TOKEN limits, sometimes disabled, one in eight a
    /// policy the vault must refuse (BadPolicy). Returns whether the policy is valid.
    function _dailyPolicy(uint256 seed) internal view returns (bytes memory p, bool ok) {
        uint256 k = seed % 8;
        uint256 v = (seed >> 3) % 4;
        uint256 ethLimit = bound(_rand(seed, 1), 1, 2 ether);
        uint256 tokLimit = bound(_rand(seed, 2), 1, 60e18);
        address[] memory tks;
        uint256[] memory lims;
        if (k == 6) return (abi.encode(address(0), tks, lims), true); // disabled
        if (k == 7) {
            // Refused: disabled with a token, a duplicate token, a zero limit, the vault as the key.
            tks = new address[](v == 1 ? 2 : 1);
            lims = new uint256[](tks.length);
            tks[0] = v == 2 ? address(token) : ETH;
            lims[0] = v == 2 ? 0 : ethLimit;
            if (v == 1) (tks[1], lims[1]) = (ETH, ethLimit);
            address key = v == 0 ? address(0) : v == 3 ? address(vault) : D1;
            return (abi.encode(key, tks, lims), false);
        }
        if (v < 2) {
            tks = new address[](1);
            lims = new uint256[](1);
            (tks[0], lims[0]) = v == 0 ? (ETH, ethLimit) : (address(token), tokLimit);
        } else {
            tks = new address[](2);
            lims = new uint256[](2);
            (tks[0], lims[0], tks[1], lims[1]) =
                v == 2 ? (ETH, ethLimit, address(token), tokLimit) : (address(token), tokLimit, ETH, ethLimit);
        }
        return (abi.encode(k < 3 ? D1 : D2, tks, lims), true);
    }

    /// @dev SetAgent params: half the time the first pool address that is not an agent (so the list fills up, and on
    /// a full list the call is refused TooManyAgents), otherwise any pool address; ETH or TOKEN, a non-empty subset of
    /// ALICE/BOB/CAROL, a random limit and an expiry from one second to 1000 days ahead; one in eight breaks one rule
    /// (BadPolicy).
    function _agentPolicy(uint256 seed) internal view returns (bytes memory p, address agent, bool ok) {
        agent = _agentAt(seed % POOL);
        if ((seed >> 20) % 2 == 0) {
            for (uint256 i; i < POOL; ++i) {
                if (!mAgent[_agentAt(i)].active) {
                    agent = _agentAt(i);
                    break;
                }
            }
        }
        address tk = (seed >> 4) % 2 == 0 ? ETH : address(token);
        uint256 mask = (seed >> 5) % 8;
        if (mask == 0) mask = 1;
        uint256 n = (mask & 1) + ((mask >> 1) & 1) + ((mask >> 2) & 1);
        address[] memory r = new address[](n);
        uint256 j;
        for (uint256 i; i < 3; ++i) {
            if (mask & (1 << i) != 0) r[j++] = recipients[i];
        }
        uint256 limit = tk == ETH ? bound(_rand(seed, 3), 1, 1 ether) : bound(_rand(seed, 3), 1, 40e18);
        uint256 e = (seed >> 8) % 8;
        uint64 expiry = uint64(
            _now()
                + (e == 0
                        ? 1
                        : e < 3 ? bound(_rand(seed, 4), 1 hours, 4 days) : bound(_rand(seed, 4), 30 days, 1000 days))
        );
        ok = true;
        if ((seed >> 11) % 8 == 0) {
            ok = false;
            uint256 b = (seed >> 14) % 7;
            if (b == 0) agent = address(0);
            else if (b == 1) agent = address(vault);
            else if (b == 2) r = new address[](0);
            else if (b == 3) r[0] = address(0);
            else if (b == 4) r[n - 1] = address(vault);
            else if (b == 5) limit = 0;
            else expiry = uint64(_now() - (seed >> 17) % 2); // now or one second ago
        }
        p = abi.encode(agent, tk, r, limit, expiry);
    }

    function _apply(uint8 kind, bytes memory p) internal {
        uint256 d = _day();
        if (kind == TRANSFER_ETH || kind == TRANSFER_ERC20) {
            mainSpends++;
        } else if (kind == MIGRATE) {
            migrated++;
        } else if (kind == UNFREEZE) {
            mFrozen = false;
            unfreezes++;
        } else if (kind == SET_SENTINEL) {
            // setup only: the sentinel stays S1 for the run
        } else if (kind == SET_DAILY_KEY) {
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
        } else if (kind == SET_AGENT) {
            (address agent, address tk, address[] memory r, uint256 limit, uint64 expiry) =
                abi.decode(p, (address, address, address[], uint256, uint64));
            MAgent storage m = mAgent[agent];
            if (!m.active) mOrder.push(agent);
            else if (mSpent[agent][ETH][d] != 0 || mSpent[agent][address(token)][d] != 0) sameRoleResets++;
            m.active = true;
            m.token = tk;
            m.limit = limit;
            m.expiry = expiry;
            m.recipients = r;
            agentSets++;
        } else if (kind == REVOKE_AGENT) {
            address agent = abi.decode(p, (address));
            MAgent storage m = mAgent[agent];
            m.active = false;
            m.token = address(0);
            m.limit = 0;
            m.expiry = 0;
            delete m.recipients;
            uint256 last = mOrder.length - 1;
            for (uint256 i; i <= last; ++i) {
                if (mOrder[i] == agent) {
                    mOrder[i] = mOrder[last];
                    break;
                }
            }
            mOrder.pop();
            revokes++;
        } else {
            violations++; // the handler never sends another kind
        }
    }

    receive() external payable {}
}

contract VexV2RolesInvariantTest is Test {
    uint256 constant START_ETH = 10 ether;
    uint256 constant START_TOK = 200e18;

    VexV2 vault;
    MockERC20 token;
    RolesHandler handler;

    function setUp() public {
        vm.warp(1_700_000_000);
        AcceptRegisteredMlDsa ml = new AcceptRegisteredMlDsa();
        WotsMerkleVerifier wots = new WotsMerkleVerifier();
        bytes[] memory pks = new bytes[](40);
        for (uint256 i; i < pks.length; ++i) {
            pks[i] = new bytes(1952);
            pks[i][0] = bytes1(uint8(i + 1));
            ml.register(pks[i]);
        }

        uint32[] memory leaves = new uint32[](1);
        SparseWotsTree rec = new SparseWotsTree(keccak256("roles invariant recovery seed"), leaves);
        address[3] memory g = [address(0x6001), address(0x6002), address(0x6003)];
        vault = new VexV2(ml, wots, keccak256(pks[0]), rec.pubSeed(), rec.root(), g);
        vm.deal(address(vault), START_ETH);
        token = new MockERC20();
        token.mint(address(vault), START_TOK);

        handler = new RolesHandler(vault, token, pks);
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](20);
        for (uint256 i; i < 4; ++i) sel[i] = RolesHandler.dailySpend.selector;
        for (uint256 i = 4; i < 9; ++i) sel[i] = RolesHandler.agentSpend.selector;
        for (uint256 i = 9; i < 14; ++i) sel[i] = RolesHandler.mainAction.selector;
        sel[14] = RolesHandler.warp.selector;
        sel[15] = RolesHandler.warp.selector;
        sel[16] = RolesHandler.freeze.selector;
        sel[17] = RolesHandler.deposit.selector;
        sel[18] = RolesHandler.propose.selector;
        sel[19] = RolesHandler.finalize.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 200
    function invariant_modelHolds() public view {
        assertEq(handler.violations(), 0, "model violations");
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 200
    function invariant_roleSpendsWithinDailyLimit() public view {
        assertEq(handler.overLimit(), 0, "a (role, token, day) total exceeded its limit");
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 200
    function invariant_frozenVaultNeverLoses() public view {
        assertEq(handler.frozenLeaks(), 0, "funds left a frozen vault");
        assertEq(vault.frozen(), handler.mFrozen(), "frozen");
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 200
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
                    " mainActions=",
                    vm.toString(handler.mainActions()),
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
                    " badPolicy=",
                    vm.toString(handler.badPolicyRefused()),
                    " tooManyAgents=",
                    vm.toString(handler.tooManyAgentsRefused()),
                    " fullListRevokes=",
                    vm.toString(handler.fullListRevokes()),
                    " maxAgents=",
                    vm.toString(handler.maxAgents()),
                    " sameRoleResets=",
                    vm.toString(handler.sameRoleResets()),
                    " revokes=",
                    vm.toString(handler.revokes())
                ),
                string.concat(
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
