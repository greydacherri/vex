// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPQVerifier} from "./interfaces/IPQVerifier.sol";
import {Keycove} from "./Keycove.sol";

/// @title KeycoveFactory
/// @notice Deploys Keycoves with CREATE2 so a vault's address is known from its key before it exists.
/// Salt = keccak256(abi.encode(block.chainid, pubSeed, root)); one vault per initial key and chain.
/// The chain id in the salt keeps a key's vault address different on every chain, even where the
/// factory itself has the same address. No owner, no fees.
contract KeycoveFactory {
    /// @notice Verifier given to every vault this factory creates.
    IPQVerifier public immutable verifier;

    event VaultCreated(address indexed vault, bytes32 pubSeed, bytes32 root);

    /// @dev Raised instead of letting the CREATE2 collision burn all forwarded gas.
    error VaultExists(address vault);

    constructor(IPQVerifier verifier_) {
        verifier = verifier_;
    }

    /// @notice Deploy the vault for (pubSeed, root). Reverts with VaultExists if it already exists.
    function create(bytes32 pubSeed, bytes32 root) external returns (address vault) {
        address predicted = predict(pubSeed, root);
        if (predicted.code.length != 0) revert VaultExists(predicted);
        vault = address(new Keycove{salt: _salt(pubSeed, root)}(verifier, pubSeed, root));
        emit VaultCreated(vault, pubSeed, root);
    }

    /// @notice Address `create(pubSeed, root)` deploys (or deployed) to on this chain.
    function predict(bytes32 pubSeed, bytes32 root) public view returns (address) {
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(type(Keycove).creationCode, abi.encode(verifier, pubSeed, root)));
        return address(
            uint160(
                uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), _salt(pubSeed, root), initCodeHash)))
            )
        );
    }

    function _salt(bytes32 pubSeed, bytes32 root) internal view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, pubSeed, root));
    }
}
