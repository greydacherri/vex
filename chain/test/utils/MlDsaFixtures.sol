// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @notice Loads test/vectors/v2-fixtures.json (scripts/make-v2-fixtures.mjs): ML-DSA-65 keys from fixed seeds and
/// signatures over the exact action digests the QVaultV2 tests produce. Solidity cannot sign ML-DSA and the tests
/// do not use ffi, so the signatures are precomputed in JS from the digest formula, for a vault at a fixed address
/// on a fixed chain id. Callers must check vault.digest(kind, params) == case digest before using a signature
/// (`_fixtureCase` returns everything needed for that check). The same file carries the recovery keys (sparse
/// WOTS+ Merkle trees, signed in Solidity with SparseWotsTree) and recovery digests computed from the formula.
abstract contract MlDsaFixtures {
    Vm private constant VM_ = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    string internal constant FIXTURES = "test/vectors/v2-fixtures.json";
    /// @dev Main-key cases for the invariant test (same layout, same environment).
    string internal constant INV_FIXTURES = "test/vectors/v2-invariant-fixtures.json";
    /// @dev Main-key cases for the roles invariant test (flat arrays; see make-v2-fixtures.mjs).
    string internal constant ROLES_INV_FIXTURES = "test/vectors/v2-roles-invariant-fixtures.json";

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
    /// @dev Guardian addresses the SetGuardians fixtures name.
    address internal constant FIX_G1 = address(0x6001);
    address internal constant FIX_G2 = address(0x6002);
    address internal constant FIX_G3 = address(0x6003);
    address internal constant FIX_G4 = address(0x6004);
    /// @dev Sentinel addresses the SetSentinel fixtures name.
    address internal constant FIX_S1 = address(0x5E01);
    address internal constant FIX_S2 = address(0x5E02);
    /// @dev Daily keys the SetDailyKey fixtures name: two ordinary addresses, a re-entering daily-key contract, and
    /// an ERC-20 that calls its recipient back on transfer.
    address internal constant FIX_D1 = address(0xDA01);
    address internal constant FIX_D2 = address(0xDA02);
    address internal constant FIX_DAILY_REENTER = 0x7100000000000000000000000000000000000008;
    address internal constant FIX_CB_TOKEN = 0x7100000000000000000000000000000000000009;
    /// @dev Agents the SetAgent / RevokeAgent fixtures name (ordinary addresses), further recipients, and an agent
    /// contract that re-enters agentSpend.
    address internal constant FIX_A1 = address(0xA901);
    address internal constant FIX_A2 = address(0xA902);
    address internal constant FIX_BOB = address(0xB0B);
    address internal constant FIX_CAROL = address(0xCA01);
    address internal constant FIX_AGENT_REENTER = 0x710000000000000000000000000000000000000a;

    struct FixtureCase {
        string key; // name of the signing key in .keys
        uint256 nonce;
        uint8 kind;
        bytes params;
        bytes32 digest;
        bytes sig;
    }

    struct FixtureRecoveryKey {
        bytes32 seed;
        uint32[] realLeaves; // the only leaves of the sparse tree that can sign
        bytes32 pubSeed;
        bytes32 root;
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
        c = _caseFrom(_fixtures(), name);
    }

    /// @dev A case from an already loaded fixture file (e.g. INV_FIXTURES).
    function _caseFrom(string memory j, string memory name) internal pure returns (FixtureCase memory c) {
        string memory p = string.concat(".cases.", name);
        c.key = VM_.parseJsonString(j, string.concat(p, ".key"));
        c.nonce = VM_.parseJsonUint(j, string.concat(p, ".nonce"));
        c.kind = uint8(VM_.parseJsonUint(j, string.concat(p, ".kind")));
        c.params = VM_.parseJsonBytes(j, string.concat(p, ".params"));
        c.digest = VM_.parseJsonBytes32(j, string.concat(p, ".digest"));
        c.sig = VM_.parseJsonBytes(j, string.concat(p, ".sig"));
    }

    /// @dev A recovery key: the seed and real leaves to build SparseWotsTree with, and the (pubSeed, root) the
    /// generator computed for that sparse tree (callers assert the Solidity tree has the same key).
    function _fixtureRecoveryKey(string memory name) internal returns (FixtureRecoveryKey memory r) {
        string memory j = _fixtures();
        string memory p = string.concat(".recoveryKeys.", name);
        r.seed = VM_.parseJsonBytes32(j, string.concat(p, ".seed"));
        uint256[] memory leaves = VM_.parseJsonUintArray(j, string.concat(p, ".realLeaves"));
        r.realLeaves = new uint32[](leaves.length);
        for (uint256 i; i < leaves.length; ++i) r.realLeaves[i] = uint32(leaves[i]);
        r.pubSeed = VM_.parseJsonBytes32(j, string.concat(p, ".pubSeed"));
        r.root = VM_.parseJsonBytes32(j, string.concat(p, ".root"));
    }

    /// @dev A recovery digest the generator computed from the formula.
    function _fixtureRecoveryDigest(string memory name)
        internal
        returns (uint256 recoveryNonce, bytes32 newMainKeyHash, bytes32 digest)
    {
        string memory j = _fixtures();
        string memory p = string.concat(".recoveryDigests.", name);
        recoveryNonce = VM_.parseJsonUint(j, string.concat(p, ".recoveryNonce"));
        newMainKeyHash = VM_.parseJsonBytes32(j, string.concat(p, ".newMainKeyHash"));
        digest = VM_.parseJsonBytes32(j, string.concat(p, ".digest"));
    }
}
