// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {WotsMerkleVerifier} from "../src/verifiers/WotsMerkleVerifier.sol";
import {QVaultFactory} from "../src/QVaultFactory.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";

contract Deploy is Script {
    function run() external {
        uint256 key = vm.envUint("DEPLOYER_KEY");
        string memory commit = vm.envOr("DEPLOY_COMMIT", string("unknown"));

        vm.startBroadcast(key);
        WotsMerkleVerifier verifier = new WotsMerkleVerifier();
        QVaultFactory factory = new QVaultFactory(IPQVerifier(address(verifier)));
        vm.stopBroadcast();

        console.log("verifier", address(verifier));
        console.log("factory ", address(factory));

        string memory o = "deployment";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "verifier", address(verifier));
        vm.serializeAddress(o, "factory", address(factory));
        vm.serializeBytes32(o, "verifierCodeHash", keccak256(address(verifier).code));
        vm.serializeBytes32(o, "factoryCodeHash", keccak256(address(factory).code));
        string memory json = vm.serializeString(o, "commit", commit);
        vm.writeJson(json, string.concat("./deployments/", vm.toString(block.chainid), ".json"));
    }
}
