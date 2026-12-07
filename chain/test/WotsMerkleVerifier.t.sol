// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {WotsSigner} from "./utils/WotsSigner.sol";

contract WotsMerkleVerifierTest is Test {
    WotsMerkleVerifier v;
    WotsSigner signer;

    bytes32 pubSeed;
    bytes32 root;
    string json;

    function setUp() public {
        v = new WotsMerkleVerifier();
        signer = new WotsSigner();
        json = vm.readFile("test/vectors/wots.json");
        pubSeed = vm.parseJsonBytes32(json, ".pubSeed");
        root = vm.parseJsonBytes32(json, ".root");
    }

    function _key() internal view returns (bytes memory) {
        return abi.encode(pubSeed, root);
    }

    function _caseAt(uint256 n) internal view returns (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) {
        string memory p = string.concat(".cases[", vm.toString(n), "]");
        digest = vm.parseJsonBytes32(json, string.concat(p, ".digest"));
        leaf = uint32(vm.parseJsonUint(json, string.concat(p, ".leaf")));
        bytes32[] memory c = vm.parseJsonBytes32Array(json, string.concat(p, ".chains"));
        bytes32[] memory pa = vm.parseJsonBytes32Array(json, string.concat(p, ".path"));
        require(c.length == 67 && pa.length == 10, "bad vector");
        for (uint256 i = 0; i < 67; i++) chains[i] = c[i];
        for (uint256 i = 0; i < 10; i++) path[i] = pa[i];
    }

    function _numCases() internal view returns (uint256) {
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".cases[", vm.toString(n), "]"))) n++;
        return n;
    }

    function test_vectorsVerify() public view {
        uint256 n = _numCases();
        assertGt(n, 0);
        for (uint256 k = 0; k < n; k++) {
            (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(k);
            (bool ok, uint256 idx) = v.verify(_key(), digest, abi.encode(leaf, chains, path));
            assertTrue(ok, "vector rejected");
            assertEq(idx, leaf);
        }
    }

    function test_rejectsTamperedChain() public view {
        (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(0);
        chains[5] = bytes32(uint256(chains[5]) ^ 1);
        (bool ok,) = v.verify(_key(), digest, abi.encode(leaf, chains, path));
        assertFalse(ok);
    }

    function test_rejectsTamperedPath() public view {
        (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(0);
        path[3] = bytes32(uint256(path[3]) ^ 1);
        (bool ok,) = v.verify(_key(), digest, abi.encode(leaf, chains, path));
        assertFalse(ok);
    }

    function test_rejectsWrongLeafIndex() public view {
        (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(0);
        (bool ok,) = v.verify(_key(), digest, abi.encode(leaf + 1, chains, path));
        assertFalse(ok);
    }

    function test_rejectsOtherDigest() public view {
        (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(0);
        (bool ok,) = v.verify(_key(), bytes32(uint256(digest) ^ 1), abi.encode(leaf, chains, path));
        assertFalse(ok);
    }

    /// @dev One WOTS chain step, as the verifier hashes it: keccak256(pubSeed | uint32 leaf | uint32 i | uint32 j | x).
    function _step(uint32 leaf, uint256 i, uint256 j, bytes32 x) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(pubSeed, leaf, uint32(i), uint32(j), x));
    }

    /// @dev The checksum is what stops the classic WOTS forgery: from a signature over `digest`, anyone can push a
    /// message chain one step further and so "sign" a digest with that digit one higher. Without the checksum (or
    /// with one encoded the wrong way round) the forgery would verify; here every such forgery, for every message
    /// digit below 15 of every vector, must be rejected. Also checks the step encoding above is the verifier's: the
    /// honest signature verifies.
    function test_checksumStopsDigitRaising() public view {
        uint256 n = _numCases();
        uint256 tried;
        for (uint256 k = 0; k < n; k++) {
            (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(k);
            (bool honest,) = v.verify(_key(), digest, abi.encode(leaf, chains, path));
            assertTrue(honest);
            for (uint256 i = 0; i < 64; i++) {
                uint256 shift = 252 - 4 * i;
                uint256 d = (uint256(digest) >> shift) & 15;
                if (d == 15) continue;
                bytes32 forgedDigest = bytes32(uint256(digest) + (1 << shift)); // digit i + 1, no carry
                bytes32 saved = chains[i];
                chains[i] = _step(leaf, i, d, saved); // the public chain value one step further up
                (bool ok,) = v.verify(_key(), forgedDigest, abi.encode(leaf, chains, path));
                assertFalse(ok, "digit-raising forgery accepted");
                chains[i] = saved;
                tried++;
            }
        }
        assertGt(tried, 64);
    }

    /// @dev Control for the test above: a forgery's raised message chain is exactly what the key holder's own
    /// signature over the raised digest contains, and only the checksum chains differ. So the rejection above comes
    /// from the checksum, not from a wrong step encoding.
    function test_checksumControl() public view {
        bytes32 seed = keccak256("checksum control");
        bytes32 digest = keccak256("some action");
        uint32 leaf = 77;
        uint256 i = 3;
        uint256 shift = 252 - 4 * i;
        uint256 d = (uint256(digest) >> shift) & 15;
        require(d < 15, "pick another digit");
        bytes32 raised = bytes32(uint256(digest) + (1 << shift));

        (bytes32 ps,, bytes memory s0) = signer.signSynthetic(seed, leaf, digest);
        (,, bytes memory s1) = signer.signSynthetic(seed, leaf, raised);
        (, bytes32[67] memory c0,) = abi.decode(s0, (uint32, bytes32[67], bytes32[10]));
        (, bytes32[67] memory c1,) = abi.decode(s1, (uint32, bytes32[67], bytes32[10]));
        bytes32 savedSeed = ps;
        assertEq(keccak256(abi.encodePacked(savedSeed, leaf, uint32(i), uint32(d), c0[i])), c1[i], "message chain");
        for (uint256 k = 0; k < 64; k++) if (k != i) assertEq(c0[k], c1[k]);
        bool checksumDiffers = c0[64] != c1[64] || c0[65] != c1[65] || c0[66] != c1[66];
        assertTrue(checksumDiffers, "the checksum chains are what a forger cannot produce");
    }

    function test_rejectsLeafOutOfRange() public view {
        (bytes32 digest,, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(0);
        (bool ok, uint256 idx) = v.verify(_key(), digest, abi.encode(uint32(1024), chains, path));
        assertFalse(ok);
        assertEq(idx, type(uint256).max);
    }

    function test_rejectsMalformedLengths() public view {
        (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(0);
        (bool ok,) = v.verify(_key(), digest, bytes.concat(abi.encode(leaf, chains, path), hex"00"));
        assertFalse(ok);
        (ok,) = v.verify(hex"1234", digest, abi.encode(leaf, chains, path));
        assertFalse(ok);
        (ok,) = v.verify(_key(), digest, "");
        assertFalse(ok);
    }

    // Cross-check of the Solidity mirror against the JS-generated vectors.
    function test_signerMatchesVectors() public view {
        bytes32 seed = vm.parseJsonBytes32(json, ".seed");
        (bytes32 ps, bytes32 r) = signer.deriveRoot(seed);
        assertEq(ps, pubSeed);
        assertEq(r, root);
        (bytes32 digest, uint32 leaf, bytes32[67] memory chains, bytes32[10] memory path) = _caseAt(0);
        assertEq(signer.sign(seed, leaf, digest), abi.encode(leaf, chains, path));
    }

    function testFuzz_signVerify(bytes32 seed, uint32 leaf, bytes32 digest) public view {
        leaf = uint32(bound(leaf, 0, 1023));
        (bytes32 ps, bytes32 r, bytes memory sig) = signer.signSynthetic(seed, leaf, digest);
        (bool ok, uint256 idx) = v.verify(abi.encode(ps, r), digest, sig);
        assertTrue(ok);
        assertEq(idx, leaf);
    }
}
