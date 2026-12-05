// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Script, console} from "forge-std/Script.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";
import {QVaultFactory} from "../src/QVaultFactory.sol";
import {QVaultFactoryV2} from "../src/QVaultFactoryV2.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";
import {IMlDsa65Verifier} from "../src/interfaces/IMlDsa65Verifier.sol";

contract Deploy is Script {
    function run() external {
        uint256 key = vm.envUint("DEPLOYER_KEY");
        string memory commit = vm.envOr("DEPLOY_COMMIT", string("unknown"));

        vm.startBroadcast(key);
        // Stage-1 contracts first so their addresses do not move.
        WotsMerkleVerifier verifier = new WotsMerkleVerifier();
        QVaultFactory factory = new QVaultFactory(IPQVerifier(address(verifier)));
        // Stage 2. The ML-DSA verifier's constructor deploys its key factory (one transaction, under the 16,777,216 cap).
        MlDsa65Verifier mlDsa = new MlDsa65Verifier();
        QVaultFactoryV2 factoryV2 = new QVaultFactoryV2(IMlDsa65Verifier(address(mlDsa)), IPQVerifier(address(verifier)));
        vm.stopBroadcast();

        console.log("verifier   ", address(verifier));
        console.log("factory    ", address(factory));
        console.log("mlDsa      ", address(mlDsa));
        console.log("factoryV2  ", address(factoryV2));

        string memory o = "deployment";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "verifier", address(verifier));
        vm.serializeAddress(o, "factory", address(factory));
        vm.serializeBytes32(o, "verifierCodeHash", keccak256(address(verifier).code));
        vm.serializeBytes32(o, "factoryCodeHash", keccak256(address(factory).code));
        vm.serializeAddress(o, "mlDsaVerifier", address(mlDsa));
        vm.serializeAddress(o, "factoryV2", address(factoryV2));
        vm.serializeBytes32(o, "mlDsaVerifierCodeHash", keccak256(address(mlDsa).code));
        vm.serializeBytes32(o, "factoryV2CodeHash", keccak256(address(factoryV2).code));
        string memory json = vm.serializeString(o, "commit", commit);
        vm.writeJson(json, string.concat("./deployments/", vm.toString(block.chainid), ".json"));
    }
}
