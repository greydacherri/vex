// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IMlDsa65Verifier} from "./interfaces/IMlDsa65Verifier.sol";
import {IPQVerifier} from "./interfaces/IPQVerifier.sol";

/// @title QVaultV2
/// @notice A vault whose main key is ML-DSA-65 (FIPS 204, pure, empty context). Each action is authorised by one
/// main-key signature over the 32-byte digest
///   keccak256(abi.encode(keccak256("QVAULT_V2_ACTION"), block.chainid, address(this), nonce, uint8 kind, keccak256(params)))
/// and the caller supplies the 1952-byte public key, which must hash to `mainKeyHash` (keccak256(pk)). ML-DSA is
/// stateless: the key signs any number of actions; replay is prevented by the nonce alone. There is no owner, no
/// upgrade path, no delegatecall; both verifiers are fixed for the life of the vault.
///
/// Action kinds (params = abi.encode of the listed fields):
///   0 TransferETH(address to, uint256 amount)
///   1 TransferERC20(address token, address to, uint256 amount)
///   2 RotateMain(bytes32 newMainKeyHash)       the new key must be registered in the ML-DSA verifier, non-zero and
///                                              different from the current main key
///   3 Migrate(address newVault, address[] tokens)
///   4 SetRecovery, 5 SetGuardians, 6 CancelRecovery: recovery management, not implemented yet (UnknownKind).
/// Anyone may submit a signed action (relayers welcome): the signature binds every field.
///
/// The recovery key (a stage-1 WOTS+ Merkle key verified by `recoveryVerifier`) and the guardians are recorded at
/// construction; the recovery paths that use them are not part of this version of the file.
contract QVaultV2 {
    uint8 internal constant TRANSFER_ETH = 0;
    uint8 internal constant TRANSFER_ERC20 = 1;
    uint8 internal constant ROTATE_MAIN = 2;
    uint8 internal constant MIGRATE = 3;
    /// @dev Highest kind `execute` accepts. Kinds 4-6 (SetRecovery, SetGuardians, CancelRecovery) are reserved.
    uint8 internal constant MAX_KIND = MIGRATE;

    /// @dev ML-DSA-65 signature length (FIPS 204). The verifier also refuses any other length; checked here too.
    uint256 internal constant SIG_BYTES = 3309;

    bytes32 internal constant ACTION_TYPEHASH = keccak256("QVAULT_V2_ACTION");

    /// @notice ML-DSA-65 verifier (main key), fixed for the life of the vault.
    IMlDsa65Verifier public immutable mlDsaVerifier;
    /// @notice WOTS+ Merkle verifier (recovery key), fixed for the life of the vault.
    IPQVerifier public immutable recoveryVerifier;

    /// @notice keccak256 of the current main ML-DSA-65 public key.
    bytes32 public mainKeyHash;
    /// @notice Number of executed main-key actions; part of every signed digest.
    uint256 public nonce;
    /// @notice Current recovery key (WOTS+ Merkle tree, 1024 leaves).
    bytes32 public recPubSeed;
    bytes32 public recRoot;
    /// @notice Every recovery key ever installed in this vault, by keccak256(abi.encode(pubSeed, root)).
    mapping(bytes32 => bool) public usedRecoveryKey;
    /// @notice Guardians: all zero (disabled) or three distinct non-zero addresses.
    address[3] public guardians;

    event Executed(uint256 indexed nonce, uint8 kind);
    event MainKeyRotated(bytes32 newMainKeyHash);
    event Migrated(address newVault);

    error InvalidSignature();
    error WrongKey();
    error UnknownKind(uint8 kind);
    error TransferFailed();
    error KeyNotRegistered();
    error SameKey();
    error BadGuardians();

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
        _checkGuardians(guardians_);
        mainKeyHash = mainKeyHash_;
        recPubSeed = recPubSeed_;
        recRoot = recRoot_;
        usedRecoveryKey[keccak256(abi.encode(recPubSeed_, recRoot_))] = true;
        guardians = guardians_;
    }

    receive() external payable {}

    /// @notice The digest the main key signs for action `kind` with `params` at the current nonce.
    function digest(uint8 kind, bytes calldata params) external view returns (bytes32) {
        return _digest(nonce, kind, params);
    }

    /// @notice Execute one action signed by the main key. `pk` is the main public key (keccak256(pk) must equal
    /// `mainKeyHash`). Reverts as a whole on any failure (no nonce is consumed by a reverted call).
    function execute(uint8 kind, bytes calldata params, bytes calldata pk, bytes calldata sig) external {
        if (kind > MAX_KIND) revert UnknownKind(kind);

        // 1. Checks: the presented key is the main key, and it signed this action at this nonce.
        if (keccak256(pk) != mainKeyHash) revert WrongKey();
        uint256 n = nonce;
        if (sig.length != SIG_BYTES || !mlDsaVerifier.verify(pk, _digest(n, kind, params), sig)) {
            revert InvalidSignature();
        }

        // 2. Effects before any interaction: a re-entrant call needs a fresh signature for the new nonce.
        nonce = n + 1;
        emit Executed(n, kind);

        // 3. Action (external calls last).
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
            emit MainKeyRotated(newHash);
        } else {
            // MIGRATE (kind <= MAX_KIND was checked above)
            (address newVault, address[] memory tokens) = abi.decode(params, (address, address[]));
            emit Migrated(newVault);
            for (uint256 i = 0; i < tokens.length; i++) {
                uint256 bal = _balanceOf(tokens[i]);
                if (bal != 0) _sendERC20(tokens[i], newVault, bal);
            }
            uint256 ethBal = address(this).balance;
            if (ethBal != 0) _sendETH(newVault, ethBal);
        }
    }

    // ------------------------------------------------------------------ internals

    function _digest(uint256 n, uint8 kind, bytes calldata params) internal view returns (bytes32) {
        return keccak256(abi.encode(ACTION_TYPEHASH, block.chainid, address(this), n, kind, keccak256(params)));
    }

    /// @dev A proposed main key must be registered (so it can sign), non-zero and not the current key.
    function _checkNewMainKey(bytes32 h) internal view {
        if (h == bytes32(0) || !mlDsaVerifier.isRegistered(h)) revert KeyNotRegistered();
        if (h == mainKeyHash) revert SameKey();
    }

    /// @dev All zero (disabled), or three distinct non-zero addresses.
    function _checkGuardians(address[3] memory g) internal pure {
        if (g[0] == address(0) && g[1] == address(0) && g[2] == address(0)) return;
        if (g[0] == address(0) || g[1] == address(0) || g[2] == address(0)) revert BadGuardians();
        if (g[0] == g[1] || g[0] == g[2] || g[1] == g[2]) revert BadGuardians();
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
