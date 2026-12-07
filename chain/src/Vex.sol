// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "./interfaces/IPQVerifier.sol";

/// @title Vex
/// @notice A vault controlled only by hash-based one-time signatures (WOTS+ leaves of a height-10
/// Merkle tree). Each action is authorised by one signature over
///   keccak256(abi.encode(keccak256("VEX_ACTION_V1"), block.chainid, address(this), nonce, kind, keccak256(params)))
/// and consumes one leaf of the current key. There is no owner, no upgrade path, no delegatecall.
///
/// Action kinds (params = abi.encode of the listed fields):
///   0 TransferETH(address to, uint256 amount)
///   1 TransferERC20(address token, address to, uint256 amount)
///   2 RotateKey(bytes32 newPubSeed, bytes32 newRoot)
///   3 Migrate(address newVault, address[] tokens)
/// The last leaf (1023) may only be used for RotateKey so a key can never be exhausted without a
/// successor. Anyone may submit a signed action (relayers welcome): the signature binds every field.
///
/// Leaf burning: a valid signature on an unused leaf always consumes that leaf and the nonce, also when the action
/// then fails (an ETH or token transfer that reverts, a balance too low): the action runs in a self-call
/// (`runAction`) whose failure is caught and reported as ActionFailed, while the leaf stays spent. A WOTS leaf must
/// never sign two different digests, and a signature that reached the chain is public, so it is spent once it is
/// seen. Only a call that reverts leaves the leaf as it was: an unknown kind or a RotateKey to a zero or already
/// used key (both refused before the signature is checked, so the client can simulate them away), an invalid
/// signature, a used leaf, or a call with too little gas to give the action its fixed ACTION_GAS (InsufficientGas:
/// the action always runs with exactly ACTION_GAS, so no submitter can make it fail on purpose and burn its leaf).
/// Clients must still treat a leaf as burned once its signature has left the device, and only ever re-send that same
/// signature.
///
/// Key reuse: a WOTS leaf must never sign two different digests. Within this vault, every key
/// (pubSeed, root) ever installed is recorded in `usedKey` and RotateKey to any of them reverts
/// with KeyAlreadyUsed, so an epoch change can never re-activate leaves that already signed.
/// The vault CANNOT detect a key that is reused across two different vaults (or chains): clients
/// must derive a fresh seed for every vault and every rotation and never install one key twice.
contract Vex {
    uint8 internal constant TRANSFER_ETH = 0;
    uint8 internal constant TRANSFER_ERC20 = 1;
    uint8 internal constant ROTATE_KEY = 2;
    uint8 internal constant MIGRATE = 3;

    uint256 internal constant LEAVES = 1024;
    uint256 internal constant LAST_LEAF = LEAVES - 1;
    /// @dev 1024 leaves = 4 bitmap words per key epoch.
    uint256 internal constant WORDS_PER_EPOCH = LEAVES / 256;

    bytes32 internal constant ACTION_TYPEHASH = keccak256("VEX_ACTION_V1");

    /// @notice Gas every transfer action (kinds 0, 1, 3) runs with, fixed so that no submitter can make an action
    /// fail by sending too little gas. An action that needs more (a receiver contract doing heavy work, a Migrate of
    /// very many tokens) fails with ActionFailed and spends its leaf.
    uint256 public constant ACTION_GAS = 2_000_000;
    /// @dev Gas kept for the code around the self-call (decode, try/catch, event).
    uint256 internal constant ACTION_GAS_MARGIN = 20_000;

    /// @notice Signature verifier, fixed for the life of the vault.
    IPQVerifier public immutable verifier;

    bytes32 public pubSeed;
    bytes32 public root;
    /// @notice Number of executed actions; part of every signed digest.
    uint256 public nonce;
    /// @notice Key generation; incremented by RotateKey. Used leaves are tracked per epoch.
    uint256 public epoch;
    /// @notice Used-leaf bitmap. Word key = epoch * 4 + leaf / 256, bit = leaf % 256.
    mapping(uint256 => uint256) public usedBitmap;
    /// @notice Every key ever installed in this vault, by keccak256(abi.encode(pubSeed, root)).
    mapping(bytes32 => bool) public usedKey;

    event Executed(uint256 indexed nonce, uint8 kind, uint256 leaf);
    event KeyRotated(bytes32 pubSeed, bytes32 root);
    event Migrated(address newVault);
    /// @notice The action signed for `nonce` failed after its leaf was consumed; `reason` is its revert data.
    event ActionFailed(uint256 indexed nonce, uint8 kind, bytes reason);

    error InvalidSignature();
    error BadKey();
    error NotSelf();
    error InsufficientGas();
    error LeafUsed(uint256 leaf);
    error LastLeafOnlyRotates();
    error UnknownKind(uint8 kind);
    error TransferFailed();
    error KeyAlreadyUsed();

    constructor(IPQVerifier verifier_, bytes32 pubSeed_, bytes32 root_) {
        if (pubSeed_ == bytes32(0) || root_ == bytes32(0)) revert BadKey();
        verifier = verifier_;
        pubSeed = pubSeed_;
        root = root_;
        usedKey[keccak256(abi.encode(pubSeed_, root_))] = true;
    }

    receive() external payable {}

    /// @notice The digest to sign for action `kind` with `params` at the current nonce.
    function digest(uint8 kind, bytes calldata params) external view returns (bytes32) {
        return _digest(nonce, kind, params);
    }

    /// @notice Whether `leaf` of the current key has been used. Out-of-range leaves report false.
    function isLeafUsed(uint256 leaf) external view returns (bool) {
        if (leaf >= LEAVES) return false;
        return usedBitmap[_word(leaf)] & (1 << (leaf & 255)) != 0;
    }

    /// @notice Execute one signed action. A valid signature on an unused leaf consumes the leaf and the nonce even
    /// when the action fails (ActionFailed); see "Leaf burning" above for the calls that revert instead.
    function execute(uint8 kind, bytes calldata params, bytes calldata sig) external {
        uint256 n = nonce;

        // 0. Refuse, before the signature is looked at, what the client can see coming: an unknown kind, and a
        //    RotateKey that could not install its key (so the last leaf, which only rotates, is never wasted).
        if (kind > MIGRATE) revert UnknownKind(kind);
        if (kind == ROTATE_KEY) _checkRotate(params);

        // 1. Verify. Trust only `ok`; the index is meaningful only when ok is true.
        (bool ok, uint256 leaf) = verifier.verify(abi.encode(pubSeed, root), _digest(n, kind, params), sig);
        if (!ok || leaf >= LEAVES) revert InvalidSignature();

        // 2. One-time leaf checks.
        uint256 word = _word(leaf);
        uint256 bit = 1 << (leaf & 255);
        uint256 bits = usedBitmap[word];
        if (bits & bit != 0) revert LeafUsed(leaf);
        if (leaf == LAST_LEAF && kind != ROTATE_KEY) revert LastLeafOnlyRotates();

        // 3. Effects before any interaction: mark the leaf used and advance the nonce, so a
        //    re-entrant call needs a fresh signature for the new nonce and an unused leaf.
        usedBitmap[word] = bits | bit;
        nonce = n + 1;
        emit Executed(n, kind, leaf);

        // 4. Action. RotateKey was checked in step 0 and cannot fail; the others make external calls and run in a
        //    self-call, so their failure leaves the leaf and nonce consumed.
        if (kind == ROTATE_KEY) {
            _rotate(params);
            return;
        }
        // The action always gets exactly ACTION_GAS, whatever gas the submitter sent, so its outcome never depends on
        // who submits it: a call that cannot pass on ACTION_GAS (after the 1/64 the EVM keeps back) reverts here.
        if (gasleft() < ACTION_GAS + ACTION_GAS / 63 + ACTION_GAS_MARGIN) revert InsufficientGas();
        try this.runAction{gas: ACTION_GAS}(kind, params) {}
        catch (bytes memory reason) {
            emit ActionFailed(n, kind, reason);
        }
    }

    /// @notice The transfer part of an action, run by `execute` in a self-call. Not callable from outside.
    function runAction(uint8 kind, bytes calldata params) external {
        if (msg.sender != address(this)) revert NotSelf();
        if (kind == TRANSFER_ETH) {
            (address to, uint256 amount) = abi.decode(params, (address, uint256));
            _sendETH(to, amount);
        } else if (kind == TRANSFER_ERC20) {
            (address token, address to, uint256 amount) = abi.decode(params, (address, address, uint256));
            _sendERC20(token, to, amount);
        } else if (kind == MIGRATE) {
            (address newVault, address[] memory tokens) = abi.decode(params, (address, address[]));
            emit Migrated(newVault);
            for (uint256 i = 0; i < tokens.length; i++) {
                uint256 bal = _balanceOf(tokens[i]);
                if (bal != 0) _sendERC20(tokens[i], newVault, bal);
            }
            uint256 ethBal = address(this).balance;
            if (ethBal != 0) _sendETH(newVault, ethBal);
        } else {
            revert UnknownKind(kind);
        }
    }

    // ------------------------------------------------------------------ internals

    /// @dev A RotateKey target must be non-zero and never installed in this vault before.
    function _checkRotate(bytes calldata params) internal view {
        (bytes32 ps, bytes32 rt) = abi.decode(params, (bytes32, bytes32));
        if (ps == bytes32(0) || rt == bytes32(0)) revert BadKey();
        if (usedKey[keccak256(abi.encode(ps, rt))]) revert KeyAlreadyUsed();
    }

    /// @dev Installs the RotateKey target (checked by _checkRotate) with a fresh, empty leaf bitmap.
    function _rotate(bytes calldata params) internal {
        (bytes32 ps, bytes32 rt) = abi.decode(params, (bytes32, bytes32));
        usedKey[keccak256(abi.encode(ps, rt))] = true;
        pubSeed = ps;
        root = rt;
        epoch += 1;
        emit KeyRotated(ps, rt);
    }

    function _digest(uint256 n, uint8 kind, bytes calldata params) internal view returns (bytes32) {
        return keccak256(abi.encode(ACTION_TYPEHASH, block.chainid, address(this), n, kind, keccak256(params)));
    }

    function _word(uint256 leaf) internal view returns (uint256) {
        return epoch * WORDS_PER_EPOCH + (leaf >> 8);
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
