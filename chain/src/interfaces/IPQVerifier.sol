// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Post-quantum signature verifier used by vaults.
interface IPQVerifier {
    /// @param key    scheme-specific public key encoding
    /// @param digest the 32-byte digest that was signed
    /// @param sig    scheme-specific signature encoding
    /// @return ok            true iff `sig` is a valid signature of `digest` under `key`
    /// @return oneTimeIndex  index of the one-time key used (type(uint256).max for stateless schemes)
    function verify(bytes calldata key, bytes32 digest, bytes calldata sig)
        external
        view
        returns (bool ok, uint256 oneTimeIndex);
}
