// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice ML-DSA-65 (FIPS 204, pure ML-DSA, empty context) over a 32-byte digest, for keys registered first.
/// A key is identified by pkHash = keccak256(pk) (pk: 1952 bytes; signature: 3309 bytes).
interface IMlDsa65Verifier {
    /// @notice Precomputes and stores the per-key data of `pk` so that `verify` accepts it. Idempotent: registering
    /// a registered key returns its hash and changes nothing. Permissionless. Reverts for a pk that is not 1952 bytes.
    function register(bytes calldata pk) external returns (bytes32 pkHash);

    /// @notice Whether the key with keccak256(pk) == pkHash is registered.
    function isRegistered(bytes32 pkHash) external view returns (bool);

    /// @notice ML-DSA-65.Verify(pk, digest, sig) with the empty context, the message being the 32 digest bytes.
    /// @return False, never a revert, for wrong lengths, an unregistered key or an invalid signature.
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external view returns (bool);

    /// @notice ML-DSA-65.Verify(pk, digest, sig) with the context string `ctx` (FIPS 204: M' = 0x00 || |ctx| || ctx ||
    /// digest), the message being the 32 digest bytes.
    /// @return False, never a revert, for wrong lengths, a context over 255 bytes, an unregistered key or an invalid
    /// signature.
    function verifyWithContext(bytes calldata pk, bytes calldata ctx, bytes32 digest, bytes calldata sig)
        external
        view
        returns (bool);
}
