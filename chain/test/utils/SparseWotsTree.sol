// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {WotsSigner} from "./WotsSigner.sol";

/// @notice Test-only key for one seed: a real 1024-leaf Merkle tree in which only the leaves a test
/// declares up front carry their genuine WOTS public key; every other leaf is a cheap placeholder.
/// Signatures for the declared leaves are therefore genuine (real chains, real auth path, real root)
/// while building the tree costs a handful of leafPk derivations instead of 1024.
/// Chain, leaf and node hashing all come from WotsSigner.
contract SparseWotsTree is WotsSigner {
    bytes32 public immutable seed;
    bytes32 public immutable pubSeed;
    bytes32 public root;

    /// level => index => node (level 0 = leaves)
    mapping(uint256 => mapping(uint256 => bytes32)) internal nodes;
    mapping(uint256 => bool) public isReal;

    constructor(bytes32 seed_, uint32[] memory realLeaves) {
        seed = seed_;
        bytes32 ps = derivePubSeed(seed_);
        pubSeed = ps;

        bytes32[] memory level = new bytes32[](LEAVES);
        for (uint256 i = 0; i < LEAVES; i++) level[i] = keccak256(abi.encode("unused", i));
        for (uint256 k = 0; k < realLeaves.length; k++) {
            uint32 l = realLeaves[k];
            require(l < LEAVES, "leaf out of range");
            isReal[l] = true;
            level[l] = leafPk(seed_, ps, l);
        }
        for (uint256 i = 0; i < LEAVES; i++) nodes[0][i] = level[i];

        for (uint8 lv = 1; lv <= H; lv++) {
            uint256 n = level.length / 2;
            bytes32[] memory next = new bytes32[](n);
            for (uint256 k = 0; k < n; k++) {
                next[k] = node(ps, lv, uint32(k), level[2 * k], level[2 * k + 1]);
                nodes[lv][k] = next[k];
            }
            level = next;
        }
        root = level[0];
    }

    function key() external view returns (bytes32, bytes32) {
        return (pubSeed, root);
    }

    /// @notice Genuine signature of `digest` with `leaf` (which must have been declared real).
    function signLeaf(uint32 leaf, bytes32 digest) external view returns (bytes memory) {
        require(isReal[leaf], "leaf not real in this sparse tree");
        bytes32[10] memory path;
        uint256 idx = leaf;
        for (uint256 lv = 0; lv < H; lv++) {
            path[lv] = nodes[lv][idx ^ 1];
            idx >>= 1;
        }
        return abi.encode(leaf, _chains(seed, pubSeed, leaf, digest), path);
    }
}
