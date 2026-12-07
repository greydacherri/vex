// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IMlDsa65Verifier} from "../../src/interfaces/IMlDsa65Verifier.sol";

/// @notice TEST ONLY. An IMlDsa65Verifier that accepts any 3309-byte "signature" for a registered key, so a test can
/// issue as many main-key actions as it likes without precomputed ML-DSA signatures. It checks nothing about the
/// signature: tests that use it are about something else (the roles invariant), and signature binding stays covered
/// by the tests that run on the real MlDsa65Verifier (VexV2Test, the stage-2 invariant).
contract AcceptRegisteredMlDsa is IMlDsa65Verifier {
    mapping(bytes32 pkHash => bool) internal _registered;

    function register(bytes calldata pk) external returns (bytes32 pkHash) {
        require(pk.length == 1952, "pk length");
        pkHash = keccak256(pk);
        _registered[pkHash] = true;
    }

    function isRegistered(bytes32 pkHash) external view returns (bool) {
        return _registered[pkHash];
    }

    function verify(bytes calldata pk, bytes32, bytes calldata sig) external view returns (bool) {
        return _registered[keccak256(pk)] && sig.length == 3309;
    }

    function verifyWithContext(bytes calldata pk, bytes calldata, bytes32, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return _registered[keccak256(pk)] && sig.length == 3309;
    }
}
