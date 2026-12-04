// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @title WotsMerkleVerifier
/// @notice Stateless verifier for WOTS+ (w=16) signatures under a height-10 Merkle tree, all keccak256.
/// Byte layouts mirror chain/app/lib/wots.js:
///   key = abi.encode(bytes32 pubSeed, bytes32 root)                      (64 bytes)
///   sig = abi.encode(uint32 leaf, bytes32[67] chains, bytes32[10] path)  (2496 bytes, all static)
/// `verify` never reverts: any malformed or invalid input yields ok == false.
contract WotsMerkleVerifier is IPQVerifier {
    uint256 internal constant LEN = 67;
    uint256 internal constant LEN1 = 64;
    uint256 internal constant MAX = 15;
    uint256 internal constant H = 10;
    uint256 internal constant LEAVES = 1024;
    uint256 internal constant SIG_LEN = 32 + 32 * LEN + 32 * H; // 2496

    /// @inheritdoc IPQVerifier
    function verify(bytes calldata key, bytes32 digest, bytes calldata sig)
        external
        pure
        returns (bool ok, uint256 oneTimeIndex)
    {
        if (key.length != 64 || sig.length != SIG_LEN) return (false, type(uint256).max);

        bytes32 pubSeed;
        bytes32 root;
        uint256 leaf;
        uint256 sigOff;
        assembly ("memory-safe") {
            pubSeed := calldataload(key.offset)
            root := calldataload(add(key.offset, 32))
            sigOff := sig.offset
            leaf := calldataload(sigOff)
        }
        if (leaf >= LEAVES) return (false, type(uint256).max);

        bytes32 cur = _leafPk(pubSeed, leaf, digest, sigOff);
        cur = _climb(pubSeed, leaf, cur, sigOff + 32 + 32 * LEN);
        ok = cur == root;
        oneTimeIndex = ok ? leaf : type(uint256).max;
    }

    /// @dev Completes every WOTS chain from its signed digit to the top (MAX steps in total) and
    /// hashes the 67 chain ends into the leaf public key.
    function _leafPk(bytes32 pubSeed, uint256 leaf, bytes32 digest, uint256 sigOff)
        internal
        pure
        returns (bytes32 pk)
    {
        // Message digits (64 nibbles, MSB first) plus 3 checksum nibbles.
        uint256[67] memory d;
        uint256 sum;
        for (uint256 i = 0; i < LEN1; i++) {
            uint256 nib = (uint256(digest) >> (252 - 4 * i)) & 15;
            d[i] = nib;
            sum += MAX - nib;
        }
        d[64] = (sum >> 8) & 15;
        d[65] = (sum >> 4) & 15;
        d[66] = sum & 15;

        assembly ("memory-safe") {
            // Leaf buffer: pubSeed(32) | L(4) | end_0 .. end_66 (32 each) = 36 + 32*67 bytes.
            let buf := mload(0x40)
            // Step buffer (76 bytes): pubSeed(32) | L(4) | i(4) | j(4) | x(32), placed after the leaf buffer.
            let st := add(buf, 2208)
            mstore(st, pubSeed)
            mstore(add(st, 32), shl(224, leaf)) // L; later writes overwrite the zero padding
            mstore(buf, pubSeed)
            mstore(add(buf, 32), shl(224, leaf))

            for { let i := 0 } lt(i, 67) { i := add(i, 1) } {
                mstore(add(st, 36), shl(224, i))
                let x := calldataload(add(sigOff, add(32, mul(i, 32))))
                for { let j := mload(add(d, mul(i, 32))) } lt(j, 15) { j := add(j, 1) } {
                    mstore(add(st, 40), shl(224, j))
                    mstore(add(st, 44), x)
                    x := keccak256(st, 76)
                }
                mstore(add(buf, add(36, mul(i, 32))), x)
            }
            pk := keccak256(buf, 2180)
        }
    }

    /// @dev Walks the authentication path from the leaf to the root.
    /// Node preimage: pubSeed(32) | level(1) | index(4) | left(32) | right(32) = 101 bytes.
    function _climb(bytes32 pubSeed, uint256 leaf, bytes32 cur, uint256 pathOff)
        internal
        pure
        returns (bytes32)
    {
        assembly ("memory-safe") {
            let b := mload(0x40)
            mstore(b, pubSeed)
            let idx := leaf
            for { let lv := 0 } lt(lv, 10) { lv := add(lv, 1) } {
                let sibling := calldataload(add(pathOff, mul(lv, 32)))
                let parent := shr(1, idx)
                // level byte at offset 32, 4-byte index at 33..36
                mstore(add(b, 32), or(shl(248, add(lv, 1)), shl(216, parent)))
                switch and(idx, 1)
                case 1 {
                    mstore(add(b, 37), sibling)
                    mstore(add(b, 69), cur)
                }
                default {
                    mstore(add(b, 37), cur)
                    mstore(add(b, 69), sibling)
                }
                cur := keccak256(b, 101)
                idx := parent
            }
        }
        return cur;
    }
}
