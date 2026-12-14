// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {TrustRegistry} from "../src/TrustRegistry.sol";
import {TrustFactory} from "../src/TrustFactory.sol";

/// @title DeployProtocol
/// @author Julio Antonio Villalobo
/// @notice Deterministic Foundry deployment script for `TrustRegistry` and `TrustFactory`.
/// @dev Reads role addresses from environment variables at runtime; never hardcodes private keys.
contract DeployProtocol is Script {
    function run() external returns (TrustRegistry registry, TrustFactory factory) {
        address admin = vm.envAddress("PROTOCOL_ADMIN");
        address registrar = vm.envAddress("KYC_REGISTRAR");
        address factoryDeployer = vm.envAddress("TRUST_DEPLOYER");

        vm.startBroadcast();
        registry = new TrustRegistry(admin, registrar);
        factory = new TrustFactory(address(registry), admin, factoryDeployer);
        vm.stopBroadcast();

        console2.log("TrustRegistry deployed at:", address(registry));
        console2.log("TrustFactory deployed at:", address(factory));
    }
}
