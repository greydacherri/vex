// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IMlDsa65Verifier} from "./interfaces/IMlDsa65Verifier.sol";
import {IPQVerifier} from "./interfaces/IPQVerifier.sol";
import {KeycoveV2} from "./KeycoveV2.sol";

/// @title KeycoveFactoryV2
/// @notice Deploys KeycoveV2 vaults with CREATE2 so a vault's address is known from its keys before it exists.
/// Salt = keccak256(abi.encode(block.chainid, mainKeyHash, recPubSeed, recRoot, guardians)): the chain id keeps a
/// key's vault address different on every chain, and every argument is part of the address. The main key must already
/// be registered in the ML-DSA verifier (a vault whose main key cannot sign would hold unmovable funds). No owner,
/// no fees.
contract KeycoveFactoryV2 {
    IMlDsa65Verifier public immutable mlDsaVerifier;
    IPQVerifier public immutable recoveryVerifier;

    event VaultCreatedV2(address indexed vault, bytes32 mainKeyHash);

    error KeyNotRegistered();
    /// @dev Raised instead of letting the CREATE2 collision burn all forwarded gas.
    error VaultExists(address vault);

    constructor(IMlDsa65Verifier ml, IPQVerifier wots) {
        mlDsaVerifier = ml;
        recoveryVerifier = wots;
    }

    /// @notice Deploy the vault for these keys. Other argument errors (recovery key, guardians) revert in the vault's
    /// constructor.
    function create(bytes32 mainKeyHash, bytes32 recPubSeed, bytes32 recRoot, address[3] calldata guardians)
        external
        returns (address vault)
    {
        if (mainKeyHash == bytes32(0) || !mlDsaVerifier.isRegistered(mainKeyHash)) revert KeyNotRegistered();
        address predicted = predict(mainKeyHash, recPubSeed, recRoot, guardians);
        if (predicted.code.length != 0) revert VaultExists(predicted);
        vault = address(
            new KeycoveV2{salt: _salt(mainKeyHash, recPubSeed, recRoot, guardians)}(
                mlDsaVerifier, recoveryVerifier, mainKeyHash, recPubSeed, recRoot, guardians
            )
        );
        emit VaultCreatedV2(vault, mainKeyHash);
    }

    /// @notice Address `create(...)` deploys (or deployed) to on this chain.
    function predict(bytes32 mainKeyHash, bytes32 recPubSeed, bytes32 recRoot, address[3] calldata guardians)
        public
        view
        returns (address)
    {
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(
                type(KeycoveV2).creationCode,
                abi.encode(mlDsaVerifier, recoveryVerifier, mainKeyHash, recPubSeed, recRoot, guardians)
            )
        );
        bytes32 salt = _salt(mainKeyHash, recPubSeed, recRoot, guardians);
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initCodeHash)))));
    }

    function _salt(bytes32 mainKeyHash, bytes32 recPubSeed, bytes32 recRoot, address[3] calldata guardians)
        internal
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, mainKeyHash, recPubSeed, recRoot, guardians));
    }
}
