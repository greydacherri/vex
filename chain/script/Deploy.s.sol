// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Script, console} from "forge-std/Script.sol";
import {MlDsa65Verifier} from "../src/verifiers/MlDsa65Verifier.sol";

/// @dev This script imports the ML-DSA sources, so Foundry compiles its whole unit with the restricted via_ir profile.
/// Contracts that are configured for the default profile are therefore NOT built with `new` here (that would embed
/// via_ir code in the script): they are deployed from their own default-profile artifacts in out/, so the deployed
/// runtime code equals the canonical per-contract build. scripts/check-deployment.mjs re-checks that against the chain.
contract Deploy is Script {
    string constant WOTS = "out/WotsMerkleVerifier.sol/WotsMerkleVerifier.json";
    string constant FACTORY = "out/VexFactory.sol/VexFactory.json";
    string constant FACTORY_V2 = "out/VexFactoryV2.sol/VexFactoryV2.json";

    function run() external {
        // DEPLOYER_KEY is optional: without it the script broadcasts from the wallet given on the command line,
        // e.g. `--browser --sender <address>` to sign each transaction in a browser wallet.
        uint256 key = vm.envOr("DEPLOYER_KEY", uint256(0));
        string memory commit = vm.envOr("DEPLOY_COMMIT", string("unknown"));

        if (key != 0) vm.startBroadcast(key);
        else vm.startBroadcast();
        // Stage-1 contracts first so their addresses do not move.
        address verifier = vm.deployCode(WOTS);
        address factory = vm.deployCode(FACTORY, abi.encode(verifier));
        // Stage 2. The ML-DSA verifier's constructor deploys its key factory (one transaction, under the 16,777,216 cap).
        MlDsa65Verifier mlDsa = new MlDsa65Verifier();
        address factoryV2 = vm.deployCode(FACTORY_V2, abi.encode(address(mlDsa), verifier));
        vm.stopBroadcast();

        console.log("verifier   ", verifier);
        console.log("factory    ", factory);
        console.log("mlDsa      ", address(mlDsa));
        console.log("factoryV2  ", factoryV2);

        string memory o = "deployment";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "verifier", verifier);
        vm.serializeAddress(o, "factory", factory);
        vm.serializeBytes32(o, "verifierCodeHash", verifier.codehash);
        vm.serializeBytes32(o, "factoryCodeHash", factory.codehash);
        vm.serializeAddress(o, "mlDsaVerifier", address(mlDsa));
        vm.serializeAddress(o, "factoryV2", factoryV2);
        vm.serializeBytes32(o, "mlDsaVerifierCodeHash", address(mlDsa).codehash);
        vm.serializeBytes32(o, "factoryV2CodeHash", factoryV2.codehash);
        string memory json = vm.serializeString(o, "commit", commit);
        vm.writeJson(json, string.concat("./deployments/", vm.toString(block.chainid), ".json"));
    }
}
