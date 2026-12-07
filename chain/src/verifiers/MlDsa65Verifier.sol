// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IMlDsa65Verifier} from "../interfaces/IMlDsa65Verifier.sol";
import {ML_DSA_65} from "../vendor/mldsa/IMLDSAVerifier.sol";
import {MLDSA} from "../vendor/mldsa/MLDSA.sol";
import {MLDSAKeyFactory, MLDSAKeys} from "../vendor/mldsa/MLDSAKeyFactory.sol";

/// @title MlDsa65Verifier: ML-DSA-65 over a 32-byte digest, for registered keys
/// @notice FIPS 204 ML-DSA.Verify, pure (not HashML-DSA), empty context (`verify`) or a given context
/// (`verifyWithContext`), message = the 32 digest bytes, through the
/// vendored skalenetwork/mldsa-solidity library (src/vendor/mldsa, see its VERSION).
///
/// `register(pk)` has the key factory compute, on-chain from pk, the key's precomputed data (tr, Â, NTT(t1·2^d)) and
/// store it in data contracts at CREATE2 addresses derived from (factory, ML-DSA-65, keccak256(pk)). Only the factory
/// can occupy those addresses, and it only puts there what it computed from the key with that hash, so `verify`
/// trusts the data by address. The factory is created by this contract's constructor and never changes.
///
/// No owner, no admin, no upgrade. The factory is permissionless: a key registered there directly is registered here.
/// @dev Never reverts in `verify` (barring out-of-gas): wrong lengths, an unregistered key or an invalid signature
/// give false.
contract MlDsa65Verifier is IMlDsa65Verifier {
    error InvalidPublicKeyLength();

    uint256 public constant PK_BYTES = 1952;
    uint256 public constant SIG_BYTES = 3309;

    /// @notice The key factory holding every registered key's precomputed data.
    MLDSAKeyFactory public immutable FACTORY;

    constructor() {
        FACTORY = new MLDSAKeyFactory();
    }

    /// @inheritdoc IMlDsa65Verifier
    /// @dev One transaction: registerA (Â) then registerT (tr, t̂). Both are idempotent at the factory, so a key that
    /// is partly registered (for example T only, or Â committed but not stored) is completed.
    function register(bytes calldata pk) external returns (bytes32 pkHash) {
        if (pk.length != PK_BYTES) revert InvalidPublicKeyLength();
        pkHash = keccak256(pk);
        if (MLDSAKeys.isRegistered(address(FACTORY), ML_DSA_65, pkHash)) return pkHash;
        FACTORY.registerA(ML_DSA_65, pk);
        FACTORY.registerT(ML_DSA_65, pk);
    }

    /// @inheritdoc IMlDsa65Verifier
    function isRegistered(bytes32 pkHash) external view returns (bool) {
        return MLDSAKeys.isRegistered(address(FACTORY), ML_DSA_65, pkHash);
    }

    /// @inheritdoc IMlDsa65Verifier
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external view returns (bool) {
        return _verify(pk, "", digest, sig);
    }

    /// @inheritdoc IMlDsa65Verifier
    function verifyWithContext(bytes calldata pk, bytes calldata ctx, bytes32 digest, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return _verify(pk, ctx, digest, sig);
    }

    function _verify(bytes calldata pk, bytes memory ctx, bytes32 digest, bytes calldata sig)
        internal
        view
        returns (bool)
    {
        if (pk.length != PK_BYTES || sig.length != SIG_BYTES || ctx.length > 255) return false;
        // Empty unless every data contract of keccak256(pk) under ML-DSA-65 is deployed.
        bytes memory blob = MLDSAKeys.load(address(FACTORY), ML_DSA_65, keccak256(pk));
        if (blob.length == 0) return false;
        return MLDSA.verifyPrecomputedWithContext(ML_DSA_65, blob, ctx, abi.encodePacked(digest), sig);
    }
}
