// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RWATokenFactory} from "../src/RWATokenFactory.sol";

/// @title DeployProtocol
/// @author Julio Antonio Villalobo
/// @notice Deterministic Foundry deployment script for `IdentityRegistry` and `RWATokenFactory`.
/// @dev Reads role addresses from environment variables at runtime; never hardcodes private keys.
contract DeployProtocol is Script {
    function run() external returns (IdentityRegistry registry, RWATokenFactory factory) {
        address admin = vm.envAddress("PROTOCOL_ADMIN");
        address registrar = vm.envAddress("KYC_REGISTRAR");
        address factoryDeployer = vm.envAddress("FACTORY_DEPLOYER");

        vm.startBroadcast();
        registry = new IdentityRegistry(admin, registrar);
        factory = new RWATokenFactory(address(registry), admin, factoryDeployer);
        vm.stopBroadcast();

        console2.log("IdentityRegistry deployed at:", address(registry));
        console2.log("RWATokenFactory deployed at:", address(factory));
    }
}
