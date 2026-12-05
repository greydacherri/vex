// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "./interfaces/IPQVerifier.sol";

/// @title Keycove
/// @notice A vault controlled only by hash-based one-time signatures (WOTS+ leaves of a height-10
/// Merkle tree). Each action is authorised by one signature over
///   keccak256(abi.encode(keccak256("KEYCOVE_ACTION_V1"), block.chainid, address(this), nonce, kind, keccak256(params)))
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
/// Key reuse: a WOTS leaf must never sign two different digests. Within this vault, every key
/// (pubSeed, root) ever installed is recorded in `usedKey` and RotateKey to any of them reverts
/// with KeyAlreadyUsed, so an epoch change can never re-activate leaves that already signed.
/// The vault CANNOT detect a key that is reused across two different vaults (or chains): clients
/// must derive a fresh seed for every vault and every rotation and never install one key twice.
contract Keycove {
    uint8 internal constant TRANSFER_ETH = 0;
    uint8 internal constant TRANSFER_ERC20 = 1;
    uint8 internal constant ROTATE_KEY = 2;
    uint8 internal constant MIGRATE = 3;

    uint256 internal constant LEAVES = 1024;
    uint256 internal constant LAST_LEAF = LEAVES - 1;
    /// @dev 1024 leaves = 4 bitmap words per key epoch.
    uint256 internal constant WORDS_PER_EPOCH = LEAVES / 256;

    bytes32 internal constant ACTION_TYPEHASH = keccak256("KEYCOVE_ACTION_V1");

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

    error InvalidSignature();
    error LeafUsed(uint256 leaf);
    error LastLeafOnlyRotates();
    error UnknownKind(uint8 kind);
    error TransferFailed();
    error KeyAlreadyUsed();

    constructor(IPQVerifier verifier_, bytes32 pubSeed_, bytes32 root_) {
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

    /// @notice Execute one signed action. Reverts as a whole on any failure (no leaf or nonce is
    /// consumed by a reverted call).
    function execute(uint8 kind, bytes calldata params, bytes calldata sig) external {
        uint256 n = nonce;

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

        // 4. Action (external calls last).
        if (kind == TRANSFER_ETH) {
            (address to, uint256 amount) = abi.decode(params, (address, uint256));
            _sendETH(to, amount);
        } else if (kind == TRANSFER_ERC20) {
            (address token, address to, uint256 amount) = abi.decode(params, (address, address, uint256));
            _sendERC20(token, to, amount);
        } else if (kind == ROTATE_KEY) {
            (bytes32 newPubSeed, bytes32 newRoot) = abi.decode(params, (bytes32, bytes32));
            bytes32 keyId = keccak256(abi.encode(newPubSeed, newRoot));
            if (usedKey[keyId]) revert KeyAlreadyUsed(); // reverts the whole call: leaf and nonce untouched
            usedKey[keyId] = true;
            pubSeed = newPubSeed;
            root = newRoot;
            epoch += 1; // fresh, empty bitmap words
            emit KeyRotated(newPubSeed, newRoot);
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
