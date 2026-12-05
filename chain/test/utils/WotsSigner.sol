// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Test-only Solidity mirror of chain/app/lib/wots.js (WOTS+ w=16, Merkle height 10, keccak256).
contract WotsSigner {
    uint256 internal constant LEN = 67;
    uint256 internal constant MAX = 15;
    uint256 internal constant H = 10;
    uint256 internal constant LEAVES = 1024;

    function derivePubSeed(bytes32 seed) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("KEYCOVE-PUBSEED", seed));
    }

    function digits(bytes32 digest) public pure returns (uint8[67] memory d) {
        uint256 sum;
        for (uint256 i = 0; i < 64; i++) {
            d[i] = uint8((uint256(digest) >> (252 - 4 * i)) & 15);
            sum += MAX - d[i];
        }
        d[64] = uint8((sum >> 8) & 15);
        d[65] = uint8((sum >> 4) & 15);
        d[66] = uint8(sum & 15);
    }

    function step(bytes32 pubSeed, uint32 leaf, uint32 i, uint32 j, bytes32 x) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(pubSeed, leaf, i, j, x));
    }

    function chain(bytes32 pubSeed, uint32 leaf, uint32 i, bytes32 x, uint256 from, uint256 to)
        internal
        pure
        returns (bytes32)
    {
        // Reuses free memory as scratch (without bumping the pointer) so 1M steps do not grow memory.
        assembly ("memory-safe") {
            let b := mload(0x40)
            mstore(b, pubSeed)
            mstore(add(b, 32), shl(224, leaf))
            mstore(add(b, 36), shl(224, i))
            for { let j := from } lt(j, to) { j := add(j, 1) } {
                mstore(add(b, 40), shl(224, j))
                mstore(add(b, 44), x)
                x := keccak256(b, 76)
            }
        }
        return x;
    }

    function secretKey(bytes32 seed, uint32 leaf, uint32 i) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, leaf, i));
    }

    function leafPk(bytes32 seed, bytes32 pubSeed, uint32 leaf) public pure returns (bytes32) {
        bytes memory b = new bytes(36 + 32 * LEN);
        assembly ("memory-safe") {
            mstore(add(b, 32), pubSeed)
            mstore(add(b, 64), shl(224, leaf))
        }
        for (uint32 i = 0; i < LEN; i++) {
            bytes32 e = chain(pubSeed, leaf, i, secretKey(seed, leaf, i), 0, MAX);
            assembly ("memory-safe") {
                mstore(add(add(b, 68), mul(i, 32)), e)
            }
        }
        return keccak256(b);
    }

    function node(bytes32 pubSeed, uint8 level, uint32 index, bytes32 l, bytes32 r) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(pubSeed, level, index, l, r));
    }

    function _allLeaves(bytes32 seed, bytes32 pubSeed) internal pure returns (bytes32[] memory lv) {
        lv = new bytes32[](LEAVES);
        for (uint32 l = 0; l < LEAVES; l++) lv[l] = leafPk(seed, pubSeed, l);
    }

    /// @notice Full key derivation (1024 leaves x 67 chains x 15 steps; expensive).
    function deriveRoot(bytes32 seed) public pure returns (bytes32 pubSeed, bytes32 root) {
        pubSeed = derivePubSeed(seed);
        bytes32[] memory level = _allLeaves(seed, pubSeed);
        for (uint8 lv = 1; lv <= H; lv++) {
            uint256 n = level.length / 2;
            bytes32[] memory next = new bytes32[](n);
            for (uint256 k = 0; k < n; k++) next[k] = node(pubSeed, lv, uint32(k), level[2 * k], level[2 * k + 1]);
            level = next;
        }
        root = level[0];
    }

    function _chains(bytes32 seed, bytes32 pubSeed, uint32 leaf, bytes32 digest)
        internal
        pure
        returns (bytes32[67] memory c)
    {
        uint8[67] memory d = digits(digest);
        for (uint32 i = 0; i < LEN; i++) c[i] = chain(pubSeed, leaf, i, secretKey(seed, leaf, i), 0, d[i]);
    }

    /// @notice Honest signature against the real tree (expensive: derives the whole tree).
    function sign(bytes32 seed, uint32 leaf, bytes32 digest) public pure returns (bytes memory sig) {
        bytes32 pubSeed = derivePubSeed(seed);
        bytes32[10] memory path;
        bytes32[] memory level = _allLeaves(seed, pubSeed);
        uint256 idx = leaf;
        for (uint8 lv = 0; lv < H; lv++) {
            path[lv] = level[idx ^ 1];
            uint256 n = level.length / 2;
            bytes32[] memory next = new bytes32[](n);
            for (uint256 k = 0; k < n; k++) next[k] = node(pubSeed, lv + 1, uint32(k), level[2 * k], level[2 * k + 1]);
            level = next;
            idx >>= 1;
        }
        sig = abi.encode(leaf, _chains(seed, pubSeed, leaf, digest), path);
    }

    /// @notice Cheap signer for fuzzing: the sibling nodes are pseudo-random, and the matching root
    /// is computed bottom-up from this leaf only. The signature is valid under the returned root
    /// (a tree whose other leaves are unknown), which exercises exactly the verifier's logic.
    function signSynthetic(bytes32 seed, uint32 leaf, bytes32 digest)
        public
        pure
        returns (bytes32 pubSeed, bytes32 root, bytes memory sig)
    {
        pubSeed = derivePubSeed(seed);
        bytes32[10] memory path;
        bytes32 cur = leafPk(seed, pubSeed, leaf);
        uint256 idx = leaf;
        for (uint8 lv = 0; lv < H; lv++) {
            path[lv] = keccak256(abi.encodePacked("sibling", seed, lv));
            uint32 parent = uint32(idx >> 1);
            cur = (idx & 1 == 1)
                ? node(pubSeed, lv + 1, parent, path[lv], cur)
                : node(pubSeed, lv + 1, parent, cur, path[lv]);
            idx = parent;
        }
        root = cur;
        sig = abi.encode(leaf, _chains(seed, pubSeed, leaf, digest), path);
    }
}
