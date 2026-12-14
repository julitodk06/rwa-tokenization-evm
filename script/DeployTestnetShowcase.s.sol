// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {IIdentityRegistry} from "../src/interfaces/IIdentityRegistry.sol";
import {RWASecurityToken} from "../src/RWASecurityToken.sol";
import {RWATokenFactory} from "../src/RWATokenFactory.sol";
import {YieldDistributor} from "../src/YieldDistributor.sol";

/// @title TestnetUSDC
/// @notice Minimal 6-decimal settlement stablecoin used strictly for public testnet yield demos.
contract TestnetUSDC is ERC20 {
    address public immutable MINTER;

    error UnauthorizedMinter();

    constructor(address minter_) ERC20("Testnet USD Coin", "tUSDC") {
        MINTER = minter_;
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        if (msg.sender != MINTER) revert UnauthorizedMinter();
        _mint(to, amount);
    }
}

/// @title DeployTestnetShowcase
/// @author Julio Antonio Villalobo
/// @notice Deploys the full RWA reference protocol onto a public EVM testnet (e.g., Sepolia,
///         Base Sepolia, Polygon Amoy) and executes a live end-to-end compliance & yield lifecycle
///         so technical reviewers can inspect verified contracts, events, and balances on-chain.
/// @dev Refuses execution on major mainnets (`chainid` 1, 137, 42161, 8453, 10, 43114).
///      Reads no hardcoded private keys; pass `--account <keystore>` or `--private-key` at runtime.
contract DeployTestnetShowcase is Script {
    error MainnetDeploymentBlocked(uint256 chainId);

    uint256 internal constant MAX_SUPPLY = 1_000_000 ether;
    uint256 internal constant RENT_DISTRIBUTION_USDC = 10_000 * 1e6;

    function run() external {
        if (
            block.chainid == 1 || block.chainid == 10 || block.chainid == 137 || block.chainid == 8453
                || block.chainid == 42_161 || block.chainid == 43_114
        ) {
            revert MainnetDeploymentBlocked(block.chainid);
        }

        // Default demo investor addresses (deterministic non-sensitive testnet addresses)
        address secondaryInvestor = vm.envOr("DEMO_INVESTOR_B", address(0x000000000000000000000000000000000000bEEF));
        address complianceDemoTarget =
            vm.envOr("DEMO_FREEZE_TARGET", address(0x000000000000000000000000000000000000F00D));

        vm.startBroadcast();

        address deployer = msg.sender;

        // 1. Deploy canonical IdentityRegistry & RWATokenFactory
        IdentityRegistry registry = new IdentityRegistry(deployer, deployer);
        RWATokenFactory factory = new RWATokenFactory(address(registry), deployer, deployer);

        // 2. Onboard verified investors (zero PII on-chain: only jurisdiction, tier, expiry & dossier hash)
        uint64 kycExpiry = uint64(block.timestamp + 365 days);
        registry.registerInvestor(
            deployer,
            32, // ISO-3166 Argentina
            IIdentityRegistry.AccreditationLevel.INSTITUTIONAL,
            kycExpiry,
            keccak256("testnet-kyc-dossier-primary-v1")
        );
        registry.registerInvestor(
            secondaryInvestor,
            840, // ISO-3166 United States
            IIdentityRegistry.AccreditationLevel.ACCREDITED,
            kycExpiry,
            keccak256("testnet-kyc-dossier-secondary-v1")
        );

        // 3. Deploy an isolated RWA Security Token offering via RWATokenFactory
        bytes32 assetId = keccak256("RWA-TORRE-NORTE-TESTNET-SERIES-A");
        address tokenAddr = factory.createOffering(
            RWATokenFactory.CreateOfferingParams({
                name: "Torre Norte RWA Series A (Testnet)",
                symbol: "TNR-A",
                assetId: assetId,
                offeringDocumentURI: "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                maxSupply: MAX_SUPPLY,
                minAccreditation: IIdentityRegistry.AccreditationLevel.ACCREDITED,
                admin: deployer,
                issuer: deployer,
                compliance: deployer,
                pauser: deployer
            })
        );
        RWASecurityToken securityToken = RWASecurityToken(tokenAddr);

        // 4. Deploy YieldDistributor and grant SNAPSHOT_ROLE on RWASecurityToken
        YieldDistributor distributor = new YieldDistributor(tokenAddr, deployer, deployer, deployer);
        securityToken.grantRole(securityToken.SNAPSHOT_ROLE(), address(distributor));

        // 5. Primary issuance (75% primary investor, 25% secondary investor = 100% of MAX_SUPPLY)
        securityToken.mint(deployer, 750_000 ether);
        securityToken.mint(secondaryInvestor, 250_000 ether);

        // 6. Demonstrate compliance freeze event on-chain
        securityToken.freezeAccount(complianceDemoTarget);

        // 7. Fund a 10,000 tUSDC rent distribution (seals Snapshot #1 atomically) and claim 75% (7,500 tUSDC)
        TestnetUSDC tusdc = new TestnetUSDC(deployer);
        tusdc.mint(deployer, RENT_DISTRIBUTION_USDC);
        tusdc.approve(address(distributor), RENT_DISTRIBUTION_USDC);

        uint64 claimDeadline = uint64(block.timestamp + 180 days);
        uint256 distributionId = distributor.createDistribution(
            address(tusdc), RENT_DISTRIBUTION_USDC, claimDeadline, "ipfs://QmTestnetRentStatementQ1"
        );
        uint256 claimed = distributor.claim(distributionId);

        vm.stopBroadcast();

        console2.log("=== RWA Testnet Showcase Deployment Summary ===");
        console2.log("Chain ID:            ", block.chainid);
        console2.log("Deployer / Admin:    ", deployer);
        console2.log("IdentityRegistry:    ", address(registry));
        console2.log("RWATokenFactory:     ", address(factory));
        console2.log("RWASecurityToken:    ", tokenAddr);
        console2.log("YieldDistributor:    ", address(distributor));
        console2.log("TestnetUSDC (6 dec): ", address(tusdc));
        console2.log("Distribution ID:     ", distributionId);
        console2.log("Primary Claim (6d):  ", claimed);
    }
}
