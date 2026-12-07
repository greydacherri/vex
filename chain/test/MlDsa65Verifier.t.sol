// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {MLDSAKeyFactory} from "../src/vendor/mldsa/MLDSAKeyFactory.sol";
import {ML_DSA_65} from "../src/vendor/mldsa/IMLDSAVerifier.sol";
import {GasMeter, TxGas} from "./utils/TxGas.sol";

/// @notice MlDsa65Verifier: the vendored ML-DSA-65 verifier (registered-key path) behind register / isRegistered / verify.
///
/// Vectors:
///   test/vectors/mldsa65-acvp.json    NIST ACVP ML-DSA-sigVer-FIPS204, ML-DSA-65, external interface, pure. ACVP has
///                                     no empty-context 32-byte-message case, so these go through the key data that
///                                     `register` stored, with each case's own context and message (factory's
///                                     verifyWithContext over the same precomputed blob that `verify` reads).
///   test/vectors/mldsa65-digest.json  Pure ML-DSA-65, empty context, 32-byte digest, from an independent implementation
///                                     (OpenSSL via Node), through `verify` itself.
/// Both files: scripts/make-mldsa-vectors.mjs.
///
/// Gas: forge runs with isolate = true, so a gasleft() delta around a call made directly from the test body is the gas
/// of a whole transaction (it includes the 21,000 base cost and calldata, or the EIP-7623 calldata floor). To get
/// execution gas alone, calls are made through GasMeter (a nested call, not a transaction): "exec" is the gas the
/// nested call used (it includes the CALL itself, so it over-states slightly), and "tx" = 21,000 + the larger of
/// (calldata gas + exec) and the EIP-7623 calldata floor; calldata gas is 4 per zero byte and 16 per non-zero byte.
/// The cap tests give the nested call exactly (cap - 21,000 - calldata gas). GasMeter, _calldataGas and _txGas live in
/// test/utils/TxGas.sol (shared with VexV2.t.sol).
contract MlDsa65VerifierTest is Test, TxGas {
    uint256 constant PK_BYTES = 1952;
    uint256 constant SIG_BYTES = 3309;

    MlDsa65Verifier v;
    GasMeter meter;

    // Digest vectors, case 6 is the base of the tampered cases (key 0, digest 100, valid).
    bytes[] dPk;
    bytes32[] dDigest;
    bytes[] dSig;
    bool[] dPassed;
    string[] dReason;
    uint256 constant BASE = 6;

    function setUp() public {
        v = new MlDsa65Verifier();
        meter = new GasMeter();
        string memory j = vm.readFile("test/vectors/mldsa65-digest.json");
        dPk = vm.parseJsonBytesArray(j, ".pk");
        dDigest = vm.parseJsonBytes32Array(j, ".digest");
        dSig = vm.parseJsonBytesArray(j, ".sig");
        dPassed = vm.parseJsonBoolArray(j, ".passed");
        dReason = vm.parseJsonStringArray(j, ".reason");
        assertTrue(dPassed[BASE], "base case must be a valid signature");
    }

    function _flip(bytes memory b, uint256 bit) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[bit / 8] = c[bit / 8] ^ bytes1(uint8(1) << uint8(bit % 8));
    }

    // ── Vectors ──────────────────────────────────────────────────────────────

    function test_acvpVectors() public {
        string memory j = vm.readFile("test/vectors/mldsa65-acvp.json");
        uint256[] memory ids = vm.parseJsonUintArray(j, ".tcId");
        bytes[] memory pk = vm.parseJsonBytesArray(j, ".pk");
        bytes[] memory m = vm.parseJsonBytesArray(j, ".msg");
        bytes[] memory ctx = vm.parseJsonBytesArray(j, ".ctx");
        bytes[] memory sig = vm.parseJsonBytesArray(j, ".sig");
        bool[] memory expected = vm.parseJsonBoolArray(j, ".passed");
        string[] memory reason = vm.parseJsonStringArray(j, ".reason");
        MLDSAKeyFactory f = v.FACTORY();
        uint256 pass;
        uint256 fail;
        for (uint256 n; n < ids.length; ++n) {
            string memory what = string.concat("tcId ", vm.toString(ids[n]), ": ", reason[n]);
            bytes32 h = _registerCapped(pk[n], what);
            assertEq(h, keccak256(pk[n]), what);
            assertTrue(v.isRegistered(h), what);
            assertEq(f.verifyWithContext(ML_DSA_65, h, ctx[n], m[n], sig[n]), expected[n], what);
            if (expected[n]) ++pass;
            else ++fail;
        }
        assertEq(pass, 3, "ACVP expected-pass cases");
        assertEq(fail, 12, "ACVP expected-fail cases");
    }

    function test_digestVectors() public {
        uint256 pass;
        for (uint256 n; n < dPk.length; ++n) {
            _registerCapped(dPk[n], dReason[n]);
            assertEq(v.verify(dPk[n], dDigest[n], dSig[n]), dPassed[n], dReason[n]);
            if (dPassed[n]) ++pass;
        }
        assertEq(pass, 7, "digest expected-pass cases");
        assertEq(dPk.length - pass, 11, "digest expected-fail cases");
    }

    // Vectors from the browser app's JS implementation (vendored noble, deterministic signing):
    // scripts/make-mldsa-vectors.mjs js.
    function test_jsVectorsVerify() public {
        string memory j = vm.readFile("test/vectors/mldsa65.json");
        bytes memory pk = vm.parseJsonBytes(j, ".pk");
        bytes32 pkHash = vm.parseJsonBytes32(j, ".pkHash");
        assertEq(keccak256(pk), pkHash, "pkHash is keccak256(pk)");
        assertEq(v.register(pk), pkHash);
        for (uint256 n; n < 3; ++n) {
            string memory p = string.concat(".cases[", vm.toString(n), "]");
            bytes32 digest = vm.parseJsonBytes32(j, string.concat(p, ".digest"));
            bytes memory sig = vm.parseJsonBytes(j, string.concat(p, ".sig"));
            assertTrue(v.verify(pk, digest, sig), "js signature verifies");
            bytes memory bad = vm.parseJsonBytes(j, string.concat(p, ".sig"));
            bad[100] ^= 0x01;
            assertFalse(v.verify(pk, digest, bad), "tampered js signature");
            assertFalse(v.verify(pk, digest ^ bytes32(uint256(1)), sig), "other digest");
        }
    }

    // ── Behaviour ────────────────────────────────────────────────────────────

    function test_unregisteredKeyReturnsFalse() public {
        (bytes memory pk, bytes32 d, bytes memory sig) = (dPk[BASE], dDigest[BASE], dSig[BASE]);
        assertFalse(v.isRegistered(keccak256(pk)));
        assertFalse(v.verify(pk, d, sig), "valid signature, key not registered");
        v.register(pk);
        assertTrue(v.verify(pk, d, sig), "same signature once registered");
    }

    function test_partialRegistrationIsNotRegistered() public {
        (bytes memory pk, bytes32 d, bytes memory sig) = (dPk[BASE], dDigest[BASE], dSig[BASE]);
        bytes32 h = keccak256(pk);
        MLDSAKeyFactory f = v.FACTORY();
        f.registerT(ML_DSA_65, pk); // T data only, through the factory directly
        assertFalse(v.isRegistered(h));
        assertFalse(v.verify(pk, d, sig));
        f.commitA(ML_DSA_65, pk); // Â committed, not stored
        assertFalse(v.isRegistered(h));
        assertFalse(v.verify(pk, d, sig));
        assertEq(v.register(pk), h); // completes it
        assertTrue(v.isRegistered(h));
        assertTrue(v.verify(pk, d, sig));
    }

    function test_wrongLengthsReturnFalse() public {
        (bytes memory pk, bytes32 d, bytes memory sig) = (dPk[BASE], dDigest[BASE], dSig[BASE]);
        v.register(pk);
        assertTrue(v.verify(pk, d, sig));
        bytes memory pk1951 = new bytes(PK_BYTES - 1);
        for (uint256 i; i < pk1951.length; ++i) pk1951[i] = pk[i];
        bytes memory sig3308 = new bytes(SIG_BYTES - 1);
        for (uint256 i; i < sig3308.length; ++i) sig3308[i] = sig[i];
        assertFalse(v.verify(pk1951, d, sig), "pk 1951");
        assertFalse(v.verify(bytes.concat(pk, hex"00"), d, sig), "pk 1953");
        assertFalse(v.verify(pk, d, sig3308), "sig 3308");
        assertFalse(v.verify(pk, d, bytes.concat(sig, hex"00")), "sig 3310");
        assertFalse(v.verify("", d, sig), "pk empty");
        assertFalse(v.verify(pk, d, ""), "sig empty");
    }

    function test_registerRejectsWrongLength() public {
        bytes memory pk = dPk[BASE];
        bytes memory pk1951 = new bytes(PK_BYTES - 1);
        for (uint256 i; i < pk1951.length; ++i) pk1951[i] = pk[i];
        vm.expectRevert(MlDsa65Verifier.InvalidPublicKeyLength.selector);
        v.register(pk1951);
        vm.expectRevert(MlDsa65Verifier.InvalidPublicKeyLength.selector);
        v.register(bytes.concat(pk, hex"00"));
        vm.expectRevert(MlDsa65Verifier.InvalidPublicKeyLength.selector);
        v.register("");
    }

    function test_tamperedSigReturnsFalse() public {
        (bytes memory pk, bytes32 d, bytes memory sig) = (dPk[BASE], dDigest[BASE], dSig[BASE]);
        v.register(pk);
        assertTrue(v.verify(pk, d, sig));
        // c~ (bytes 0..47), z (48..3247), hint (3248..3308): first, inner and last bits of each.
        uint256[9] memory bits =
            [uint256(0), 47 * 8 + 7, 48 * 8, 1000 * 8 + 3, 3247 * 8 + 7, 3248 * 8, 3300 * 8, 3308 * 8, 3308 * 8 + 7];
        for (uint256 n; n < bits.length; ++n) {
            assertFalse(v.verify(pk, d, _flip(sig, bits[n])), string.concat("sig bit ", vm.toString(bits[n])));
        }
        assertFalse(v.verify(pk, d ^ bytes32(uint256(1)), sig), "digest bit 0");
        assertFalse(v.verify(pk, d ^ bytes32(uint256(1) << 255), sig), "digest bit 255");
        // A registered key that did not sign: register a flipped pk too, so the failure is the signature's.
        bytes memory other = _flip(pk, 33 * 8);
        v.register(other);
        assertFalse(v.verify(other, d, sig), "other registered key");
    }

    function testFuzz_tamperedSigReturnsFalse(uint256 bit) public {
        (bytes memory pk, bytes32 d, bytes memory sig) = (dPk[BASE], dDigest[BASE], dSig[BASE]);
        v.register(pk);
        bit = bound(bit, 0, SIG_BYTES * 8 - 1);
        assertFalse(v.verify(pk, d, _flip(sig, bit)));
    }

    function _meter(bytes memory cd, uint256 gasLimit) internal returns (bool ok, bytes memory ret, uint256 used) {
        return meter.run(address(v), cd, gasLimit);
    }

    /// @dev register(pk) as a capped transaction would run it: the nested call gets exactly (cap - 21,000 - calldata
    /// gas) and must succeed, and the estimated transaction gas must be under the cap (asserted for every vector key).
    // ── Hint encoding (FIPS 204 Algorithm 21) ────────────────────────────────
    // sig = c~ (48) | z (5 * 640) | h (omega + k = 55 + 6): h[0..55) are the hint indices, h[55 + r] the running count
    // after row r. The base case has 41 hints (rows end at 4, 11, 18, 27, 36, 41), so h[41..55) is zero padding.
    uint256 constant H_OFF = 48 + 3200;
    uint256 constant OMEGA = 55;

    function _hintCase(function(bytes memory) internal pure mutate) internal returns (bool) {
        _registerCapped(dPk[BASE], "base");
        bytes memory s = bytes.concat(dSig[BASE]);
        assertEq(uint8(s[H_OFF + OMEGA + 5]), 41, "base case hint count");
        mutate(s);
        return v.verify(dPk[BASE], dDigest[BASE], s);
    }

    function _padNonZero(bytes memory s) internal pure {
        s[H_OFF + 50] = 0x01; // inside the zero padding: the hint vector itself is unchanged
    }

    function _rowEndOverOmega(bytes memory s) internal pure {
        s[H_OFF + OMEGA + 5] = bytes1(uint8(OMEGA + 1));
    }

    function _rowEndDecreasing(bytes memory s) internal pure {
        s[H_OFF + OMEGA + 2] = bytes1(uint8(10)); // row 2 ends before row 1 (11)
    }

    function _indexRepeated(bytes memory s) internal pure {
        s[H_OFF + 1] = s[H_OFF + 0]; // row 0's first two indices equal
    }

    function _indexDecreasing(bytes memory s) internal pure {
        (s[H_OFF + 0], s[H_OFF + 1]) = (s[H_OFF + 1], s[H_OFF + 0]);
    }

    /// @dev Non-zero padding after the last hint leaves the hint vector, and so c~, unchanged: a verifier that does
    /// not check the padding accepts it, which makes signatures malleable. It must be rejected.
    function test_hintPaddingMustBeZero() public {
        assertTrue(_hintCase(_noop), "control: the unmodified base signature verifies");
        assertFalse(_hintCase(_padNonZero), "non-zero hint padding accepted");
    }

    function test_malformedHintsRejected() public {
        assertFalse(_hintCase(_rowEndOverOmega), "row end > omega");
        assertFalse(_hintCase(_rowEndDecreasing), "decreasing row end");
        assertFalse(_hintCase(_indexRepeated), "repeated index in a row");
        assertFalse(_hintCase(_indexDecreasing), "decreasing indices in a row");
    }

    function _noop(bytes memory) internal pure {}

    // ── Context ──────────────────────────────────────────────────────────────
    /// @dev A VexV2 main-key signature (context "VEX_V2", from scripts/make-v2-fixtures.mjs) verifies only with that
    /// context; any other context, the empty one included, and a context over 255 bytes give false.
    function test_contextBindsSignature() public {
        string memory j = vm.readFile("test/vectors/v2-fixtures.json");
        bytes memory pk = vm.parseJsonBytes(j, ".keys.main.pk");
        bytes32 d = vm.parseJsonBytes32(j, ".cases.eth_transfer.digest");
        bytes memory s = vm.parseJsonBytes(j, ".cases.eth_transfer.sig");
        _registerCapped(pk, "fixture main key");
        assertTrue(v.verifyWithContext(pk, "VEX_V2", d, s));
        assertFalse(v.verify(pk, d, s), "empty context");
        assertFalse(v.verifyWithContext(pk, "VEX_V3", d, s), "other context");
        assertFalse(v.verifyWithContext(pk, "", d, s), "empty context, explicitly");
        assertFalse(v.verifyWithContext(pk, new bytes(256), d, s), "context over 255 bytes");
    }

    function _registerCapped(bytes memory pk, string memory what) internal returns (bytes32 h) {
        bytes memory cd = abi.encodeCall(MlDsa65Verifier.register, (pk));
        (bool ok, bytes memory ret, uint256 used) = _meter(cd, TX_GAS_CAP - 21000 - _calldataGas(cd));
        assertTrue(ok, string.concat("register under the tx cap: ", what));
        assertLt(_txGas(used, cd), TX_GAS_CAP, what);
        h = abi.decode(ret, (bytes32));
    }

    function test_registerIdempotent() public {
        bytes memory pk = dPk[BASE];
        bytes32 h = v.register(pk);
        assertEq(h, keccak256(pk));
        (bool ok, bytes memory ret, uint256 used) = _meter(abi.encodeCall(MlDsa65Verifier.register, (pk)), 1_000_000);
        assertTrue(ok);
        assertEq(abi.decode(ret, (bytes32)), h);
        assertLt(used, 30_000, "re-registering does no work");
        assertTrue(v.isRegistered(h));
        assertTrue(v.verify(pk, dDigest[BASE], dSig[BASE]));
        // A key registered at the factory directly is registered here too, and register() is then a no-op.
        bytes memory pk2 = dPk[0];
        MLDSAKeyFactory f = v.FACTORY();
        f.registerA(ML_DSA_65, pk2);
        f.registerT(ML_DSA_65, pk2);
        assertTrue(v.isRegistered(keccak256(pk2)));
        assertEq(v.register(pk2), keccak256(pk2));
        assertTrue(v.verify(pk2, dDigest[0], dSig[0]));
    }

    // ── Transaction gas cap (EIP-7825) ───────────────────────────────────────

    function test_registerFitsTxCap() public {
        bytes memory pk = dPk[BASE];
        bytes memory cd = abi.encodeCall(MlDsa65Verifier.register, (pk));
        (bool ok,, uint256 used) = _meter(cd, TX_GAS_CAP - 21000 - _calldataGas(cd));
        assertTrue(ok, "register must succeed with the gas a capped transaction leaves");
        assertTrue(v.isRegistered(keccak256(pk)));
        assertLt(_txGas(used, cd), TX_GAS_CAP);
    }

    function test_verifyFitsTxCap() public {
        (bytes memory pk, bytes32 d, bytes memory sig) = (dPk[BASE], dDigest[BASE], dSig[BASE]);
        v.register(pk);
        bytes memory cd = abi.encodeCall(MlDsa65Verifier.verify, (pk, d, sig));
        (bool ok, bytes memory ret, uint256 used) = _meter(cd, TX_GAS_CAP - 21000 - _calldataGas(cd));
        assertTrue(ok, "verify must finish with the gas a capped transaction leaves");
        assertTrue(abi.decode(ret, (bool)));
        assertLt(_txGas(used, cd), TX_GAS_CAP);
    }

    /// @dev register (fresh key and again) and verify each fit the cap as a transaction. Published figures come from
    /// test/Gas.t.sol. Each meter call is its own isolated transaction, so state is cold.
    function test_gasFitsCap() public {
        (bytes memory pk, bytes32 d, bytes memory sig) = (dPk[BASE], dDigest[BASE], dSig[BASE]);
        bytes memory regCd = abi.encodeCall(MlDsa65Verifier.register, (pk));
        bytes memory verCd = abi.encodeCall(MlDsa65Verifier.verify, (pk, d, sig));
        (bool ok,, uint256 regExec) = _meter(regCd, TX_GAS_CAP);
        assertTrue(ok);
        (bool ok2,,) = _meter(regCd, TX_GAS_CAP);
        assertTrue(ok2);
        (bool ok3, bytes memory ret, uint256 verExec) = _meter(verCd, TX_GAS_CAP);
        assertTrue(ok3 && abi.decode(ret, (bool)));
        assertLt(_txGas(regExec, regCd), TX_GAS_CAP, "register tx over the cap");
        assertLt(_txGas(verExec, verCd), TX_GAS_CAP, "verify tx over the cap");
    }
}
