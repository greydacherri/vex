// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IMlDsa65Verifier} from "./interfaces/IMlDsa65Verifier.sol";
import {IPQVerifier} from "./interfaces/IPQVerifier.sol";

/// @title VexV2
/// @notice A vault whose main key is ML-DSA-65 (FIPS 204, pure, context "VEX_V2"), with a WOTS+ Merkle recovery key and
/// optional 2-of-3 guardians that can replace the main key after a 48-hour delay the main key can cancel.
///
/// MAIN KEY. Each action is authorised by one main-key signature over the 32-byte digest
///   keccak256(abi.encode(keccak256("VEX_V2_ACTION"), block.chainid, address(this), nonce, uint8 kind, keccak256(params)))
/// signed as ML-DSA with the context string "VEX_V2" (FIPS 204 M' = 0x00 || 6 || "VEX_V2" || digest), so a main-key
/// signature is never valid for another protocol or an empty-context API, nor theirs here. The caller supplies the
/// 1952-byte public key, which must hash to `mainKeyHash` (keccak256(pk)). ML-DSA is
/// stateless: the key signs any number of actions; replay is prevented by the nonce alone. A signed action that
/// never landed stays executable until another action uses that nonce: to cancel it, sign and submit any other action
/// (for example CancelRecovery, which is harmless when nothing is pending).
///
/// Action kinds (params = abi.encode of the listed fields):
///   0 TransferETH(address to, uint256 amount)
///   1 TransferERC20(address token, address to, uint256 amount)
///   2 RotateMain(bytes32 newMainKeyHash)       the new key must be registered in the ML-DSA verifier, non-zero and
///                                              never a main key of this vault before; clears recovery (*)
///   3 Migrate(address newVault, address[] tokens)  leaves a pending proposal in place (the app cancels first)
///   4 SetRecovery(bytes32 pubSeed, bytes32 root)  non-zero, never installed in this vault before; new leaf epoch;
///                                              clears recovery (*)
///   5 SetGuardians(address[3] guardians)       all zero (disabled) or three distinct non-zero addresses; clears
///                                              recovery (*)
///   6 CancelRecovery()  (params = empty bytes)  clears recovery (*); always emits RecoveryCancelled (hash 0 when
///                                              nothing was pending)
///   7 SetDailyKey(address key, address[] tokens, uint256[] limits)  see DAILY KEY
///   8 SetAgent(address agent, address token, address[] recipients, uint256 dailyLimit, uint64 expiry)  see AGENTS
///   9 RevokeAgent(address agent)                see AGENTS
///   10 SetSentinel(address sentinel)           address(0) disables; does not change `frozen`
///   11 Unfreeze()  (params = empty bytes)       clears `frozen` (also when not frozen); the only way out of a freeze
/// (*) clears recovery: deletes the pending proposal, if any (emitting RecoveryCancelled), and bumps `guardianEpoch`
///     so every outstanding guardian approval stops counting. Replacing a leaked recovery key, a guardian set or the
///     main key thus also kills whatever proposal it may have made, in the same transaction.
/// Anyone may submit a signed action (relayers welcome): the signature binds every field.
///
/// SENTINEL. An ordinary (not post-quantum) address set by the main key that can only call freeze(). While `frozen`,
/// execute refuses the spending kinds 0, 1 and 3 with Frozen (no nonce consumed), and dailySpend and agentSpend
/// revert Frozen; every other kind (settings, including SetDailyKey, SetAgent and RevokeAgent), the recovery and
/// guardian functions and finalizeRecovery keep working, so a stolen sentinel can freeze but never move funds, and if
/// the main key is lost the recovered main key can still Unfreeze. Replacing or disabling the sentinel does not
/// unfreeze; only Unfreeze (kind 11) does.
///
/// DAILY KEY. An ordinary (not post-quantum) address set by the main key (SetDailyKey) that may call dailySpend to
/// send up to a per-token limit per UTC day (day = block.timestamp / 1 days; token address(0) = ETH). SetDailyKey
/// replaces the key and every limit at once: a token it does not name has no limit (dailySpend reverts NoLimit).
/// Rules: key address(0) disables the daily key and then takes no tokens; otherwise tokens and limits have equal
/// length <= 8, no duplicate token and no zero limit (else BadPolicy). Spent amounts are recorded per (daily key
/// address, token, day): re-setting the same key keeps today's spent amount (also with a lower limit: nothing is
/// left then), a new key starts at zero, and switching back to an earlier key the same day finds its spends still
/// counted. A stolen daily key can spend up to its limits per day until the main key replaces or disables it. The
/// vault itself is refused as the daily key (BadPolicy): it never calls dailySpend.
///
/// CALENDAR DAYS. Daily-key and agent limits are per UTC calendar day, not per rolling 24 hours: a holder can spend a
/// full limit just before 00:00 UTC and another full limit just after it, so up to 2x a limit can leave within
/// minutes. Set limits with that in mind (the app says so where limits are set).
///
/// AGENTS. Up to 8 ordinary (not post-quantum) addresses, each set by the main key (SetAgent) with its own policy:
/// one token (address(0) = ETH), 1..8 allowed recipients, a daily limit and an expiry. An agent calls agentSpend to
/// send its token to one of its recipients, up to its limit per UTC day, while block.timestamp < expiry. Rules for
/// SetAgent (else BadPolicy): agent non-zero and not the vault; recipients 1..8, none zero, none the vault, no
/// duplicate; dailyLimit non-zero; expiry > block.timestamp. A ninth agent reverts TooManyAgents; RevokeAgent removes
/// an agent (NotAgent if it is not one) and frees its place. An expired agent keeps its place until revoked.
/// SetAgent for an agent already set replaces its policy wholesale (old recipients are cleared). Spent amounts are
/// recorded per (agent address, token, day) and never cleared: re-setting the same agent, also after a revoke, keeps
/// today's spent amount for each token; a policy that switches the agent to another token counts that token's own
/// spends of today (zero if none), and switching back the same day finds the earlier spends still counted. A new
/// agent address starts at zero. A stolen agent key can send up to its limit per day, of its token, to its listed
/// recipients only, until it expires or the main key revokes it.
///
/// MAIN KEY HISTORY. Every main key ever installed (constructor, RotateMain, finalizeRecovery) is recorded in
/// `usedMainKey`, and no action or proposal can install one of them again (SameKey for the current one, KeyAlreadyUsed
/// for an earlier one). `nonce` never goes back, so without this a signature an earlier main key made for a nonce not
/// yet reached would become valid again the day the vault returned to that key.
///
/// RECOVERY. A proposal names a new main key hash (registered, non-zero, never a main key of this vault) and becomes
/// final from `eta = proposal time + RECOVERY_DELAY` on; until finalizeRecovery lands, the main key can cancel it.
/// At most one proposal is pending at a time. Proposals come from:
///   1 the recovery key: one WOTS+ signature (stage-1 parameters, 2496 bytes) over
///       keccak256(abi.encode(keccak256("VEX_V2_RECOVERY"), block.chainid, address(this), recoveryNonce, newMainKeyHash))
///     consuming one leaf of the current recovery key (used-leaf bitmap per `recoveryEpoch`, no last-leaf rule: when
///     the leaves run out, the main key installs a new recovery key) and incrementing `recoveryNonce`. A valid
///     signature on an unused leaf always burns that leaf and the nonce, also when the proposal itself cannot be
///     made (a proposal is already pending, or the named key is unregistered, zero, the current or an earlier main
///     key): the call then returns without a proposal and emits RecoveryRejected. A WOTS+ leaf must never sign two
///     different digests, and a signature that reached the chain is public, so it is spent once it is seen. Only a
///     call that reverts (wrong length, invalid signature, used leaf, out of gas) leaves the leaf as it was: clients
///     must still treat a leaf as burned once its signature has left the device, and only ever re-send that same
///     signature;
///   2 guardians: ordinary addresses calling approveRecovery(newMainKeyHash); approvals are recorded per
///     (guardianEpoch, newMainKeyHash) as a bitmask, and the second distinct guardian's approval creates the proposal.
///     `guardianEpoch` moves on RotateMain, SetRecovery, SetGuardians, CancelRecovery and finalizeRecovery, so older
///     approvals never count. Guardian approvals do not expire otherwise: a lone approval stays until one of those.
/// finalizeRecovery (anyone) sets the main key and clears the proposal; it does not touch `nonce`.
/// finalizeRecovery and RotateMain do not change the daily key, agents, sentinel or `frozen`; the new main key
/// should review them first.
///
/// There is no owner, no upgrade path, no delegatecall; both verifiers are fixed for the life of the vault. The
/// recovery paths make no external calls except to the two verifiers (view functions).
contract VexV2 {
    uint8 internal constant TRANSFER_ETH = 0;
    uint8 internal constant TRANSFER_ERC20 = 1;
    uint8 internal constant ROTATE_MAIN = 2;
    uint8 internal constant MIGRATE = 3;
    uint8 internal constant SET_RECOVERY = 4;
    uint8 internal constant SET_GUARDIANS = 5;
    uint8 internal constant CANCEL_RECOVERY = 6;
    uint8 internal constant SET_DAILY_KEY = 7;
    uint8 internal constant SET_AGENT = 8;
    uint8 internal constant REVOKE_AGENT = 9;
    uint8 internal constant SET_SENTINEL = 10;
    uint8 internal constant UNFREEZE = 11;
    /// @dev Highest kind `execute` accepts; every kind 0..MAX_KIND is defined.
    uint8 internal constant MAX_KIND = UNFREEZE;
    /// @dev Most tokens a daily-key policy may name.
    uint256 internal constant MAX_DAILY_TOKENS = 8;
    /// @dev Most agents at once, and most recipients per agent.
    uint256 internal constant MAX_AGENTS = 8;
    uint256 internal constant MAX_RECIPIENTS = 8;

    /// @notice Delay between a recovery proposal and the earliest finalize.
    uint256 public constant RECOVERY_DELAY = 48 hours;
    /// @notice `pending.source` values.
    uint8 public constant SOURCE_RECOVERY_KEY = 1;
    uint8 public constant SOURCE_GUARDIANS = 2;

    /// @dev ML-DSA-65 signature length (FIPS 204). The verifier also refuses any other length; checked here too.
    uint256 internal constant SIG_BYTES = 3309;
    /// @dev WOTS+ Merkle signature length (stage 1): abi.encode(uint32 leaf, bytes32[67], bytes32[10]).
    uint256 internal constant WOTS_SIG_BYTES = 2496;
    uint256 internal constant REC_LEAVES = 1024;
    /// @dev 1024 leaves = 4 bitmap words per recovery key epoch.
    uint256 internal constant WORDS_PER_EPOCH = REC_LEAVES / 256;

    bytes32 internal constant ACTION_TYPEHASH = keccak256("VEX_V2_ACTION");
    bytes32 internal constant RECOVERY_TYPEHASH = keccak256("VEX_V2_RECOVERY");
    /// @dev ML-DSA context string (FIPS 204 ctx) of every main-key signature.
    bytes internal constant MAIN_KEY_CONTEXT = "VEX_V2";

    struct AgentPolicy {
        address token; // address(0) = ETH
        uint64 expiry; // 0 = not an agent (a set policy always has expiry > 0)
        uint256 dailyLimit;
        address[] recipients;
    }

    struct PendingRecovery {
        bytes32 newMainKeyHash;
        uint64 eta; // 0 = nothing pending
        uint8 source; // SOURCE_RECOVERY_KEY or SOURCE_GUARDIANS
    }

    /// @notice ML-DSA-65 verifier (main key), fixed for the life of the vault.
    IMlDsa65Verifier public immutable mlDsaVerifier;
    /// @notice WOTS+ Merkle verifier (recovery key), fixed for the life of the vault.
    IPQVerifier public immutable recoveryVerifier;

    /// @notice keccak256 of the current main ML-DSA-65 public key.
    bytes32 public mainKeyHash;
    /// @notice Number of executed main-key actions; part of every signed action digest.
    uint256 public nonce;
    /// @notice Current recovery key (WOTS+ Merkle tree, 1024 leaves).
    bytes32 public recPubSeed;
    bytes32 public recRoot;
    /// @notice Recovery key generation; incremented by SetRecovery. Used leaves are tracked per epoch.
    uint256 public recoveryEpoch;
    /// @notice Number of recovery-key proposals made; part of every recovery digest.
    uint256 public recoveryNonce;
    /// @notice Used recovery leaf bitmap. Word key = recoveryEpoch * 4 + leaf / 256, bit = leaf % 256.
    mapping(uint256 => uint256) public recUsedBitmap;
    /// @notice Every recovery key ever installed in this vault, by keccak256(abi.encode(pubSeed, root)).
    mapping(bytes32 => bool) public usedRecoveryKey;
    /// @notice Guardians: all zero (disabled) or three distinct non-zero addresses.
    address[3] public guardians;
    /// @notice Approval epoch; bumped by RotateMain, SetRecovery, SetGuardians, CancelRecovery and finalizeRecovery.
    uint256 public guardianEpoch;
    /// @notice Guardian approvals: guardianEpoch => newMainKeyHash => bitmask (bit i = guardians[i]).
    mapping(uint256 => mapping(bytes32 => uint256)) public approvals;
    /// @notice The pending recovery proposal (eta == 0: none).
    PendingRecovery public pending;
    /// @notice The address allowed to call freeze(); address(0) disables it. Set by the main key (SetSentinel).
    address public sentinel;
    /// @notice While true, main-key spends (TransferETH, TransferERC20, Migrate), dailySpend and agentSpend revert
    /// Frozen. Cleared only by Unfreeze.
    bool public frozen;
    /// @notice The address allowed to call dailySpend; address(0) disables it. Set by the main key (SetDailyKey).
    address public dailyKey;
    /// @dev Tokens of the current daily-key policy (<= 8, distinct; address(0) = ETH) and their limits (non-zero).
    address[] internal _dailyTokens;
    mapping(address token => uint256) internal _dailyLimit;
    /// @dev Spent amounts: daily key address => token => day (block.timestamp / 1 days) => amount.
    mapping(address key => mapping(address token => mapping(uint256 day => uint256))) internal _dailySpent;
    /// @dev Agent policies (expiry == 0: not an agent) and the agents currently set (<= 8, unordered after a revoke).
    mapping(address agent => AgentPolicy) internal _agentPolicy;
    address[] internal _agents;
    /// @dev Spent amounts: agent address => token => day (block.timestamp / 1 days) => amount.
    mapping(address agent => mapping(address token => mapping(uint256 day => uint256))) internal _agentSpent;
    /// @notice Every main key ever installed in this vault, by keccak256(pk); none of them can be installed again.
    /// (Declared last so the slots of the state above stay where they were.)
    mapping(bytes32 => bool) public usedMainKey;

    event Executed(uint256 indexed nonce, uint8 kind);
    event MainKeyRotated(bytes32 newMainKeyHash);
    event Migrated(address newVault);
    event RecoveryProposed(bytes32 newMainKeyHash, uint64 eta, uint8 source);
    /// @notice A valid recovery-key signature burned `leaf` but made no proposal (see RECOVERY). `reason` is the
    /// selector of the error the proposal met: RecoveryPending, KeyNotRegistered, SameKey or KeyAlreadyUsed.
    event RecoveryRejected(bytes32 newMainKeyHash, uint256 leaf, bytes4 reason);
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

    error InvalidSignature();
    error WrongKey();
    error UnknownKind(uint8 kind);
    error TransferFailed();
    error KeyNotRegistered();
    error SameKey();
    error BadGuardians();
    error BadRecoveryKey();
    error KeyAlreadyUsed();
    error LeafUsed(uint256 leaf);
    error RecoveryPending();
    error NoPendingRecovery();
    error TooEarly();
    error NotGuardian();
    error AlreadyApproved();
    error Frozen();
    error NotSentinel();
    error NotDailyKey();
    error NoLimit(address token);
    error OverLimit(uint256 remaining);
    error BadPolicy();
    error BadRecipient();
    error NotAgent();
    error AgentExpired();
    error RecipientNotAllowed();
    error WrongToken();
    error TooManyAgents();

    constructor(
        IMlDsa65Verifier ml,
        IPQVerifier wots,
        bytes32 mainKeyHash_,
        bytes32 recPubSeed_,
        bytes32 recRoot_,
        address[3] memory guardians_
    ) {
        mlDsaVerifier = ml;
        recoveryVerifier = wots;
        // A vault whose main key cannot sign would hold funds no one can move until recovery: refuse it up front.
        if (mainKeyHash_ == bytes32(0) || !ml.isRegistered(mainKeyHash_)) revert KeyNotRegistered();
        mainKeyHash = mainKeyHash_;
        usedMainKey[mainKeyHash_] = true;
        _setRecovery(recPubSeed_, recRoot_);
        _checkGuardians(guardians_);
        guardians = guardians_;
        emit GuardiansSet(guardians_);
    }

    receive() external payable {}

    // ------------------------------------------------------------------ views

    /// @notice The digest the main key signs for action `kind` with `params` at the current nonce.
    function digest(uint8 kind, bytes calldata params) external view returns (bytes32) {
        return _digest(nonce, kind, params);
    }

    /// @notice The digest the recovery key signs to propose `newMainKeyHash` at the current recovery nonce.
    function recoveryDigest(bytes32 newMainKeyHash) external view returns (bytes32) {
        return _recoveryDigest(recoveryNonce, newMainKeyHash);
    }

    /// @notice Whether `leaf` of the current recovery key has been used. Out-of-range leaves report false.
    function isRecoveryLeafUsed(uint256 leaf) external view returns (bool) {
        if (leaf >= REC_LEAVES) return false;
        return recUsedBitmap[_recWord(leaf)] & (1 << (leaf & 255)) != 0;
    }

    /// @notice Daily limit of `token` (address(0) = ETH) under the current policy; 0 = no limit (cannot spend).
    function dailyLimit(address token) external view returns (uint256) {
        return _dailyLimit[token];
    }

    /// @notice Amount of `token` the current daily key has spent today (UTC day, block.timestamp / 1 days).
    function dailySpent(address token) external view returns (uint256) {
        return _dailySpent[dailyKey][token][block.timestamp / 1 days];
    }

    /// @notice Tokens of the current daily-key policy, in the order SetDailyKey named them.
    function dailyTokens() external view returns (address[] memory) {
        return _dailyTokens;
    }

    /// @notice Policy of `agent`; all zero (and no recipients) when it is not an agent. An expired agent still
    /// reports its policy until revoked.
    function agentPolicy(address agent)
        external
        view
        returns (address token, uint256 dailyLimit, uint64 expiry, address[] memory recipients)
    {
        AgentPolicy storage p = _agentPolicy[agent];
        return (p.token, p.dailyLimit, p.expiry, p.recipients);
    }

    /// @notice Amount of its current token `agent` has spent today (UTC day); 0 when it is not an agent.
    function agentSpent(address agent) external view returns (uint256) {
        AgentPolicy storage p = _agentPolicy[agent];
        if (p.expiry == 0) return 0;
        return _agentSpent[agent][p.token][block.timestamp / 1 days];
    }

    /// @notice The agents currently set (at most 8), expired ones included until revoked.
    function agents() external view returns (address[] memory) {
        return _agents;
    }

    // ------------------------------------------------------------------ main key

    /// @notice Execute one action signed by the main key. `pk` is the main public key (keccak256(pk) must equal
    /// `mainKeyHash`). Reverts as a whole on any failure (no nonce is consumed by a reverted call).
    function execute(uint8 kind, bytes calldata params, bytes calldata pk, bytes calldata sig) external {
        if (kind > MAX_KIND) revert UnknownKind(kind);
        // A frozen vault refuses every spend up front, whoever signed it (`frozen` is public state).
        if ((kind == TRANSFER_ETH || kind == TRANSFER_ERC20 || kind == MIGRATE) && frozen) revert Frozen();

        // 1. Checks: the presented key is the main key, and it signed this action at this nonce.
        if (keccak256(pk) != mainKeyHash) revert WrongKey();
        uint256 n = nonce;
        if (sig.length != SIG_BYTES) revert InvalidSignature();
        if (!mlDsaVerifier.verifyWithContext(pk, MAIN_KEY_CONTEXT, _digest(n, kind, params), sig)) {
            revert InvalidSignature();
        }

        // 2. Effects before any interaction: a re-entrant call needs a fresh signature for the new nonce.
        nonce = n + 1;
        emit Executed(n, kind);

        // 3. Action (external calls last; kinds 2 and 4-11 make none besides the verifier view).
        if (kind == TRANSFER_ETH) {
            (address to, uint256 amount) = abi.decode(params, (address, uint256));
            _sendETH(to, amount);
        } else if (kind == TRANSFER_ERC20) {
            (address token, address to, uint256 amount) = abi.decode(params, (address, address, uint256));
            _sendERC20(token, to, amount);
        } else if (kind == ROTATE_MAIN) {
            bytes32 newHash = abi.decode(params, (bytes32));
            _checkNewMainKey(newHash); // reverts the whole call: nonce untouched
            mainKeyHash = newHash;
            usedMainKey[newHash] = true;
            emit MainKeyRotated(newHash);
            _clearRecovery(); // a later finalize must not silently overwrite this rotation
        } else if (kind == MIGRATE) {
            (address newVault, address[] memory tokens) = abi.decode(params, (address, address[]));
            emit Migrated(newVault);
            for (uint256 i = 0; i < tokens.length; i++) {
                uint256 bal = _balanceOf(tokens[i]);
                if (bal != 0) _sendERC20(tokens[i], newVault, bal);
            }
            uint256 ethBal = address(this).balance;
            if (ethBal != 0) _sendETH(newVault, ethBal);
        } else if (kind == SET_RECOVERY) {
            (bytes32 ps, bytes32 rt) = abi.decode(params, (bytes32, bytes32));
            _setRecovery(ps, rt);
            recoveryEpoch += 1; // fresh, empty bitmap words for the new key
            _clearRecovery(); // a proposal made by the replaced (possibly leaked) key dies with it
        } else if (kind == SET_GUARDIANS) {
            address[3] memory g = abi.decode(params, (address[3]));
            _checkGuardians(g);
            guardians = g;
            emit GuardiansSet(g);
            _clearRecovery(); // approvals and proposals of the old set no longer count
        } else if (kind == CANCEL_RECOVERY) {
            bytes32 h = pending.newMainKeyHash;
            bool had = _clearRecovery(); // approvals given before the cancel no longer count
            if (!had) emit RecoveryCancelled(h); // always emitted for an explicit cancel (hash 0: nothing pending)
        } else if (kind == SET_DAILY_KEY) {
            (address key, address[] memory tokens, uint256[] memory limits) =
                abi.decode(params, (address, address[], uint256[]));
            _setDailyKey(key, tokens, limits);
        } else if (kind == SET_AGENT) {
            (address agent, address token, address[] memory recipients, uint256 limit, uint64 expiry) =
                abi.decode(params, (address, address, address[], uint256, uint64));
            _setAgent(agent, token, recipients, limit, expiry);
        } else if (kind == REVOKE_AGENT) {
            _revokeAgent(abi.decode(params, (address)));
        } else if (kind == SET_SENTINEL) {
            address s = abi.decode(params, (address));
            sentinel = s; // `frozen` is left as it is: replacing the sentinel does not unfreeze
            emit SentinelSet(s);
        } else if (kind == UNFREEZE) {
            frozen = false;
            emit Unfrozen();
        } else {
            revert UnknownKind(kind); // unreachable: the kind gate above refuses every other kind
        }
    }

    // ------------------------------------------------------------------ sentinel

    /// @notice Freeze the vault: main-key, daily-key and agent spends revert Frozen until the main key signs Unfreeze.
    /// Sentinel only (always refused while the sentinel is disabled); freezing a frozen vault is allowed. Moves no
    /// funds.
    function freeze() external {
        address s = sentinel;
        if (s == address(0) || msg.sender != s) revert NotSentinel();
        frozen = true;
        emit VaultFrozen(msg.sender);
    }

    // ------------------------------------------------------------------ daily key

    /// @notice Send `amount` of `token` (address(0) = ETH) to `to`, within today's limit. Daily key only. Order of
    /// checks: Frozen (whoever calls, as execute refuses spends before the key check), NotDailyKey, BadPolicy
    /// (amount 0), BadRecipient (`to` zero or this vault), NoLimit, OverLimit(what is left today). The spent amount
    /// is recorded before the transfer; a failed transfer reverts the whole call.
    function dailySpend(address token, address to, uint256 amount) external {
        if (frozen) revert Frozen();
        address k = dailyKey;
        if (k == address(0) || msg.sender != k) revert NotDailyKey();
        if (amount == 0) revert BadPolicy();
        if (to == address(0) || to == address(this)) revert BadRecipient();
        uint256 limit = _dailyLimit[token];
        if (limit == 0) revert NoLimit(token);

        uint256 day = block.timestamp / 1 days;
        uint256 spent = _dailySpent[k][token][day];
        uint256 remaining = spent < limit ? limit - spent : 0; // a lowered limit may be below today's spent amount
        if (amount > remaining) revert OverLimit(remaining);

        _dailySpent[k][token][day] = spent + amount; // effects before the transfer: a re-entrant call sees it
        emit DailySpent(k, token, to, amount);

        if (token == address(0)) _sendETH(to, amount);
        else _sendERC20(token, to, amount);
    }

    // ------------------------------------------------------------------ agents

    /// @notice Send `amount` of `token` (address(0) = ETH) to `to`, within the calling agent's policy. Order of
    /// checks: Frozen (whoever calls), NotAgent, BadPolicy (amount 0), BadRecipient (`to` zero or this vault),
    /// AgentExpired (block.timestamp >= expiry), WrongToken, RecipientNotAllowed, OverLimit(what is left today). The
    /// spent amount is recorded before the transfer; a failed transfer reverts the whole call.
    function agentSpend(address token, address to, uint256 amount) external {
        if (frozen) revert Frozen();
        AgentPolicy storage p = _agentPolicy[msg.sender];
        uint256 expiry = p.expiry;
        if (expiry == 0) revert NotAgent();
        if (amount == 0) revert BadPolicy();
        if (to == address(0) || to == address(this)) revert BadRecipient();
        if (block.timestamp >= expiry) revert AgentExpired();
        if (token != p.token) revert WrongToken();
        if (!_contains(p.recipients, to)) revert RecipientNotAllowed();

        uint256 day = block.timestamp / 1 days;
        uint256 spent = _agentSpent[msg.sender][token][day];
        uint256 limit = p.dailyLimit;
        uint256 remaining = spent < limit ? limit - spent : 0; // a lowered limit may be below today's spent amount
        if (amount > remaining) revert OverLimit(remaining);

        _agentSpent[msg.sender][token][day] = spent + amount; // effects before the transfer: a re-entrant call sees it
        emit AgentSpent(msg.sender, token, to, amount);

        if (token == address(0)) _sendETH(to, amount);
        else _sendERC20(token, to, amount);
    }

    // ------------------------------------------------------------------ recovery

    /// @notice Propose `newMainKeyHash` with a recovery-key signature over recoveryDigest(newMainKeyHash).
    /// A valid signature on an unused leaf consumes that leaf and the current recovery nonce whether or not the
    /// proposal can be made (see RECOVERY); when it cannot, nothing else changes and RecoveryRejected is emitted.
    /// Anyone may submit the signature.
    function proposeRecovery(bytes32 newMainKeyHash, bytes calldata wotsSig) external {
        uint256 rn = recoveryNonce;
        if (wotsSig.length != WOTS_SIG_BYTES) revert InvalidSignature();
        // Trust only `ok`; the leaf index is meaningful only when ok is true.
        (bool ok, uint256 leaf) =
            recoveryVerifier.verify(abi.encode(recPubSeed, recRoot), _recoveryDigest(rn, newMainKeyHash), wotsSig);
        if (!ok || leaf >= REC_LEAVES) revert InvalidSignature();

        uint256 word = _recWord(leaf);
        uint256 bit = 1 << (leaf & 255);
        uint256 bits = recUsedBitmap[word];
        if (bits & bit != 0) revert LeafUsed(leaf);

        // The signature is valid and now public: burn its leaf before anything can stop the proposal.
        recUsedBitmap[word] = bits | bit;
        recoveryNonce = rn + 1;

        bytes4 reason = pending.eta != 0 ? RecoveryPending.selector : _newMainKeyError(newMainKeyHash);
        if (reason != bytes4(0)) {
            emit RecoveryRejected(newMainKeyHash, leaf, reason);
            return;
        }
        _propose(newMainKeyHash, SOURCE_RECOVERY_KEY);
    }

    /// @notice Guardian approval (msg.sender) of `newMainKeyHash`. The second distinct guardian approving the same
    /// key within one guardian epoch creates the proposal.
    function approveRecovery(bytes32 newMainKeyHash) external {
        uint256 bit = 1 << _guardianIndex(msg.sender);
        if (pending.eta != 0) revert RecoveryPending();
        _checkNewMainKey(newMainKeyHash);

        uint256 ep = guardianEpoch;
        uint256 mask = approvals[ep][newMainKeyHash];
        if (mask & bit != 0) revert AlreadyApproved();
        mask |= bit;
        approvals[ep][newMainKeyHash] = mask;
        emit GuardianApproved(msg.sender, newMainKeyHash);

        if (mask != bit) _propose(newMainKeyHash, SOURCE_GUARDIANS); // two distinct guardians
    }

    /// @notice Install the pending proposal's key, from `eta` on. Anyone may call it. Does not touch `nonce`.
    function finalizeRecovery() external {
        PendingRecovery memory p = pending;
        if (p.eta == 0) revert NoPendingRecovery();
        if (block.timestamp < p.eta) revert TooEarly();
        // Registration is permanent and was checked at proposal time; re-checked so a key that cannot sign is
        // never installed (that would brick the vault).
        if (!mlDsaVerifier.isRegistered(p.newMainKeyHash)) revert KeyNotRegistered();

        delete pending;
        guardianEpoch += 1; // approvals for older proposals no longer count
        mainKeyHash = p.newMainKeyHash;
        usedMainKey[p.newMainKeyHash] = true;
        emit RecoveryFinalized(p.newMainKeyHash);
    }

    // ------------------------------------------------------------------ internals

    function _digest(uint256 n, uint8 kind, bytes calldata params) internal view returns (bytes32) {
        return keccak256(abi.encode(ACTION_TYPEHASH, block.chainid, address(this), n, kind, keccak256(params)));
    }

    function _recoveryDigest(uint256 rn, bytes32 newMainKeyHash) internal view returns (bytes32) {
        return keccak256(abi.encode(RECOVERY_TYPEHASH, block.chainid, address(this), rn, newMainKeyHash));
    }

    function _recWord(uint256 leaf) internal view returns (uint256) {
        return recoveryEpoch * WORDS_PER_EPOCH + (leaf >> 8);
    }

    /// @dev Deletes the pending proposal, if any (emitting RecoveryCancelled), and bumps the approval epoch.
    /// @return had whether a proposal was pending.
    function _clearRecovery() internal returns (bool had) {
        PendingRecovery memory p = pending;
        had = p.eta != 0;
        if (had) {
            delete pending;
            emit RecoveryCancelled(p.newMainKeyHash);
        }
        guardianEpoch += 1;
    }

    function _propose(bytes32 h, uint8 source) internal {
        uint64 eta = uint64(block.timestamp + RECOVERY_DELAY);
        pending = PendingRecovery({newMainKeyHash: h, eta: eta, source: source});
        emit RecoveryProposed(h, eta, source);
    }

    /// @dev A non-zero key never installed in this vault before (the caller bumps the epoch where needed).
    function _setRecovery(bytes32 ps, bytes32 rt) internal {
        if (ps == bytes32(0) || rt == bytes32(0)) revert BadRecoveryKey();
        bytes32 keyId = keccak256(abi.encode(ps, rt));
        if (usedRecoveryKey[keyId]) revert KeyAlreadyUsed();
        usedRecoveryKey[keyId] = true;
        recPubSeed = ps;
        recRoot = rt;
        emit RecoverySet(ps, rt);
    }

    /// @dev Index of `who` among the guardians; reverts NotGuardian (always, when guardians are disabled).
    function _guardianIndex(address who) internal view returns (uint256) {
        if (who != address(0)) {
            for (uint256 i = 0; i < 3; i++) {
                if (guardians[i] == who) return i;
            }
        }
        revert NotGuardian();
    }

    /// @dev A proposed main key must be registered (so it can sign), non-zero, not the current key and never a main
    /// key of this vault before.
    function _checkNewMainKey(bytes32 h) internal view {
        bytes4 e = _newMainKeyError(h);
        if (e == KeyNotRegistered.selector) revert KeyNotRegistered();
        if (e == SameKey.selector) revert SameKey();
        if (e == KeyAlreadyUsed.selector) revert KeyAlreadyUsed();
    }

    /// @dev The error _checkNewMainKey raises for `h`, or bytes4(0) when `h` may become the main key.
    function _newMainKeyError(bytes32 h) internal view returns (bytes4) {
        if (h == bytes32(0) || !mlDsaVerifier.isRegistered(h)) return KeyNotRegistered.selector;
        if (h == mainKeyHash) return SameKey.selector;
        if (usedMainKey[h]) return KeyAlreadyUsed.selector;
        return bytes4(0);
    }

    /// @dev All zero (disabled), or three distinct non-zero addresses.
    function _checkGuardians(address[3] memory g) internal pure {
        if (g[0] == address(0) && g[1] == address(0) && g[2] == address(0)) return;
        if (g[0] == address(0) || g[1] == address(0) || g[2] == address(0)) revert BadGuardians();
        if (g[0] == g[1] || g[0] == g[2] || g[1] == g[2]) revert BadGuardians();
    }

    /// @dev Replaces the daily key and every limit (see DAILY KEY). Spent amounts are left as they are.
    function _setDailyKey(address key, address[] memory tokens, uint256[] memory limits) internal {
        uint256 n = tokens.length;
        if (n != limits.length || n > MAX_DAILY_TOKENS || (key == address(0) && n != 0) || key == address(this)) {
            revert BadPolicy();
        }
        address[] storage cur = _dailyTokens;
        for (uint256 i = cur.length; i > 0; i--) {
            delete _dailyLimit[cur[i - 1]];
            cur.pop();
        }
        // With every old limit cleared, a non-zero limit already present means a duplicate in `tokens`.
        for (uint256 i = 0; i < n; i++) {
            address t = tokens[i];
            uint256 l = limits[i];
            if (l == 0 || _dailyLimit[t] != 0) revert BadPolicy();
            _dailyLimit[t] = l;
            cur.push(t);
        }
        dailyKey = key;
        emit DailyKeySet(key);
    }

    /// @dev Sets or replaces `agent`'s policy (see AGENTS). Spent amounts are left as they are.
    function _setAgent(address agent, address token, address[] memory recipients, uint256 limit, uint64 expiry)
        internal
    {
        uint256 n = recipients.length;
        if (agent == address(0) || agent == address(this) || n == 0 || n > MAX_RECIPIENTS) revert BadPolicy();
        if (limit == 0 || expiry <= block.timestamp) revert BadPolicy();
        for (uint256 i = 0; i < n; i++) {
            address r = recipients[i];
            if (r == address(0) || r == address(this)) revert BadPolicy();
            for (uint256 k = 0; k < i; k++) {
                if (recipients[k] == r) revert BadPolicy();
            }
        }
        AgentPolicy storage p = _agentPolicy[agent];
        if (p.expiry == 0) {
            if (_agents.length >= MAX_AGENTS) revert TooManyAgents();
            _agents.push(agent);
        }
        p.token = token;
        p.expiry = expiry;
        p.dailyLimit = limit;
        p.recipients = recipients; // replaces the old list: no stale recipient survives
        emit AgentSet(agent, token, limit, expiry);
    }

    /// @dev Removes `agent` (NotAgent if it is not one): clears its policy and frees its place (swap-and-pop).
    function _revokeAgent(address agent) internal {
        if (_agentPolicy[agent].expiry == 0) revert NotAgent();
        delete _agentPolicy[agent]; // also clears its recipients
        uint256 last = _agents.length - 1;
        for (uint256 i = 0; i <= last; i++) {
            if (_agents[i] == agent) {
                _agents[i] = _agents[last];
                break;
            }
        }
        _agents.pop();
        emit AgentRevoked(agent);
    }

    function _contains(address[] storage list, address a) internal view returns (bool) {
        uint256 n = list.length;
        for (uint256 i = 0; i < n; i++) {
            if (list[i] == a) return true;
        }
        return false;
    }

    function _sendETH(address to, uint256 amount) internal {
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @dev SafeERC20 semantics: the token must have code, the call must succeed, and the return
    /// data must be empty or exactly the ABI encoding of `true`.
    function _sendERC20(address token, address to, uint256 amount) internal {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount)); // transfer(address,uint256)
        if (!ok) revert TransferFailed();
        if (ret.length != 0 && (ret.length < 32 || abi.decode(ret, (uint256)) != 1)) revert TransferFailed();
    }

    function _balanceOf(address token) internal view returns (uint256) {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, address(this))); // balanceOf(address)
        if (!ok || ret.length < 32) revert TransferFailed();
        return abi.decode(ret, (uint256));
    }
}
