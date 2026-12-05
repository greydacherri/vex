// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @notice Loads test/vectors/v2-fixtures.json (scripts/make-v2-fixtures.mjs): ML-DSA-65 keys from fixed seeds and
/// signatures over the exact action digests the QVaultV2 tests produce. Solidity cannot sign ML-DSA and the tests
/// do not use ffi, so the signatures are precomputed in JS from the digest formula, for a vault at a fixed address
/// on a fixed chain id. Callers must check vault.digest(kind, params) == case digest before using a signature
/// (`_fixtureCase` returns everything needed for that check).
abstract contract MlDsaFixtures {
    Vm private constant VM_ = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    string internal constant FIXTURES = "test/vectors/v2-fixtures.json";

    /// @dev The environment the fixtures were signed for (must match make-v2-fixtures.mjs).
    uint256 internal constant FIX_CHAIN_ID = 46630;
    address internal constant FIX_VAULT = 0x7100000000000000000000000000000000000001;
    address internal constant FIX_TOKEN = 0x7100000000000000000000000000000000000002; // MockERC20
    address internal constant FIX_NR_TOKEN = 0x7100000000000000000000000000000000000003; // NoReturnERC20
    address internal constant FIX_NEW_VAULT = 0x7100000000000000000000000000000000000004;
    address internal constant FIX_REENTER = 0x7100000000000000000000000000000000000005;
    address internal constant FIX_REJECT = 0x7100000000000000000000000000000000000006;
    address internal constant FIX_ALICE = address(0xA11CE);
    address internal constant FIX_NOCODE = address(0xBEEF);

    struct FixtureCase {
        string key; // name of the signing key in .keys
        uint256 nonce;
        uint8 kind;
        bytes params;
        bytes32 digest;
        bytes sig;
    }

    string private _json;

    function _fixtures() internal returns (string memory) {
        if (bytes(_json).length == 0) _json = VM_.readFile(FIXTURES);
        return _json;
    }

    /// @return pk the 1952-byte public key; pkHash keccak256(pk) as recorded by the generator.
    function _fixtureKey(string memory name) internal returns (bytes memory pk, bytes32 pkHash) {
        string memory j = _fixtures();
        string memory p = string.concat(".keys.", name);
        pk = VM_.parseJsonBytes(j, string.concat(p, ".pk"));
        pkHash = VM_.parseJsonBytes32(j, string.concat(p, ".pkHash"));
        require(keccak256(pk) == pkHash, "fixture pkHash is not keccak256(pk)");
    }

    function _fixtureCase(string memory name) internal returns (FixtureCase memory c) {
        string memory j = _fixtures();
        string memory p = string.concat(".cases.", name);
        c.key = VM_.parseJsonString(j, string.concat(p, ".key"));
        c.nonce = VM_.parseJsonUint(j, string.concat(p, ".nonce"));
        c.kind = uint8(VM_.parseJsonUint(j, string.concat(p, ".kind")));
        c.params = VM_.parseJsonBytes(j, string.concat(p, ".params"));
        c.digest = VM_.parseJsonBytes32(j, string.concat(p, ".digest"));
        c.sig = VM_.parseJsonBytes(j, string.concat(p, ".sig"));
    }
}
