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
