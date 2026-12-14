// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {IIdentityRegistry} from "../src/interfaces/IIdentityRegistry.sol";
import {RWASecurityToken} from "../src/RWASecurityToken.sol";
import {RWATokenFactory} from "../src/RWATokenFactory.sol";

contract RWATokenFactoryTest is Test {
    IdentityRegistry internal registry;
    RWATokenFactory internal factory;

    address internal factoryAdmin = makeAddr("factoryAdmin");
    address internal deployer = makeAddr("deployer");
    address internal registrar = makeAddr("registrar");

    address internal offeringAAdmin = makeAddr("offeringAAdmin");
    address internal offeringAIssuer = makeAddr("offeringAIssuer");
    address internal offeringACompliance = makeAddr("offeringACompliance");
    address internal offeringAPauser = makeAddr("offeringAPauser");

    address internal offeringBAdmin = makeAddr("offeringBAdmin");
    address internal offeringBIssuer = makeAddr("offeringBIssuer");
    address internal offeringBCompliance = makeAddr("offeringBCompliance");
    address internal offeringBPauser = makeAddr("offeringBPauser");

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    bytes32 internal constant ASSET_A_ID = keccak256("RWA-RESIDENCIAL-NORTE-01");
    bytes32 internal constant ASSET_B_ID = keccak256("RWA-PARQUE-LOGISTICO-02");

    function setUp() public {
        vm.warp(1_750_000_000);
        registry = new IdentityRegistry(factoryAdmin, registrar);
        factory = new RWATokenFactory(address(registry), factoryAdmin, deployer);

        uint64 expiry = uint64(block.timestamp + 365 days);
        vm.startPrank(registrar);
        registry.registerInvestor(
            alice, 32, IIdentityRegistry.AccreditationLevel.INSTITUTIONAL, expiry, keccak256("alice-kyc")
        );
        registry.registerInvestor(
            bob, 840, IIdentityRegistry.AccreditationLevel.ACCREDITED, expiry, keccak256("bob-kyc")
        );
        vm.stopPrank();
    }

    function test_CreateIsolatedOfferingsAndEmitIndexedEvents() public {
        RWATokenFactory.CreateOfferingParams memory paramsA = RWATokenFactory.CreateOfferingParams({
            name: "Residencial Norte Series A",
            symbol: "RNA-01",
            assetId: ASSET_A_ID,
            offeringDocumentURI: "ipfs://QmOfferingADeed",
            maxSupply: 500_000 ether,
            minAccreditation: IIdentityRegistry.AccreditationLevel.ACCREDITED,
            admin: offeringAAdmin,
            issuer: offeringAIssuer,
            compliance: offeringACompliance,
            pauser: offeringAPauser
        });

        RWATokenFactory.CreateOfferingParams memory paramsB = RWATokenFactory.CreateOfferingParams({
            name: "Parque Logistico Series B",
            symbol: "PLB-02",
            assetId: ASSET_B_ID,
            offeringDocumentURI: "ipfs://QmOfferingBDeed",
            maxSupply: 2_000_000 ether,
            minAccreditation: IIdentityRegistry.AccreditationLevel.INSTITUTIONAL,
            admin: offeringBAdmin,
            issuer: offeringBIssuer,
            compliance: offeringBCompliance,
            pauser: offeringBPauser
        });

        vm.expectEmit(true, false, true, true);
        emit RWATokenFactory.OfferingDeployed(
            ASSET_A_ID,
            address(0),
            offeringAAdmin,
            paramsA.name,
            paramsA.symbol,
            paramsA.maxSupply,
            paramsA.minAccreditation,
            paramsA.offeringDocumentURI
        );

        vm.prank(deployer);
        address tokenAAddr = factory.createOffering(paramsA);

        vm.prank(deployer);
        address tokenBAddr = factory.createOffering(paramsB);

        assertTrue(tokenAAddr != tokenBAddr);
        assertEq(factory.getOfferingCount(), 2);
        assertEq(factory.tokenByAssetId(ASSET_A_ID), tokenAAddr);
        assertEq(factory.tokenByAssetId(ASSET_B_ID), tokenBAddr);
        assertTrue(factory.isRegisteredToken(tokenAAddr));
        assertTrue(factory.isRegisteredToken(tokenBAddr));
        assertEq(factory.getOfferingAt(0), tokenAAddr);
        assertEq(factory.getOfferingAt(1), tokenBAddr);

        address[] memory all = factory.getAllOfferings();
        assertEq(all.length, 2);
        assertEq(all[0], tokenAAddr);
        assertEq(all[1], tokenBAddr);

        RWASecurityToken offeringA = RWASecurityToken(tokenAAddr);
        RWASecurityToken offeringB = RWASecurityToken(tokenBAddr);

        // Verify isolated compliance state & accreditation thresholds:
        // Bob is ACCREDITED -> eligible for Offering A, rejected on Offering B (requires INSTITUTIONAL)
        vm.prank(offeringAIssuer);
        offeringA.mint(bob, 10_000 ether);
        assertEq(offeringA.balanceOf(bob), 10_000 ether);

        vm.prank(offeringBIssuer);
        vm.expectRevert(
            abi.encodeWithSelector(
                RWASecurityToken.InsufficientAccreditation.selector,
                bob,
                IIdentityRegistry.AccreditationLevel.ACCREDITED,
                IIdentityRegistry.AccreditationLevel.INSTITUTIONAL
            )
        );
        offeringB.mint(bob, 10_000 ether);

        // Alice (INSTITUTIONAL) holds both offerings; freezing Alice in Offering A does NOT affect Offering B
        vm.prank(offeringAIssuer);
        offeringA.mint(alice, 5000 ether);
        vm.prank(offeringBIssuer);
        offeringB.mint(alice, 5000 ether);

        vm.prank(offeringACompliance);
        offeringA.freezeAccount(alice);
        assertTrue(offeringA.isFrozen(alice));
        assertFalse(offeringB.isFrozen(alice));

        // Offering B operations for Alice remain unaffected while Offering A is frozen
        vm.prank(offeringBIssuer);
        offeringB.mint(alice, 1000 ether);
        assertEq(offeringB.balanceOf(alice), 6000 ether);

        // Revoking Alice in the canonical IdentityRegistry blocks BOTH Offering A and Offering B immediately
        vm.prank(registrar);
        registry.revokeInvestor(alice, "Global AML alert");
        assertFalse(offeringA.canHoldTokens(alice));
        assertFalse(offeringB.canHoldTokens(alice));
    }

    function test_FactoryRejectsDuplicateAssetIdAndUnauthorizedDeployer() public {
        RWATokenFactory.CreateOfferingParams memory params = RWATokenFactory.CreateOfferingParams({
            name: "Residencial Norte Series A",
            symbol: "RNA-01",
            assetId: ASSET_A_ID,
            offeringDocumentURI: "ipfs://QmOfferingADeed",
            maxSupply: 500_000 ether,
            minAccreditation: IIdentityRegistry.AccreditationLevel.ACCREDITED,
            admin: offeringAAdmin,
            issuer: offeringAIssuer,
            compliance: offeringACompliance,
            pauser: offeringAPauser
        });

        bytes32 deployerRole = factory.DEPLOYER_ROLE();
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, alice, deployerRole)
        );
        vm.prank(alice);
        factory.createOffering(params);

        vm.prank(deployer);
        address deployed = factory.createOffering(params);

        vm.prank(deployer);
        vm.expectRevert(abi.encodeWithSelector(RWATokenFactory.OfferingAlreadyExists.selector, ASSET_A_ID, deployed));
        factory.createOffering(params);
    }

    function test_FactoryRegistryUpdateAffectsOnlyFutureOfferings() public {
        RWATokenFactory.CreateOfferingParams memory paramsA = RWATokenFactory.CreateOfferingParams({
            name: "Offering A",
            symbol: "OFFA",
            assetId: ASSET_A_ID,
            offeringDocumentURI: "ipfs://QmA",
            maxSupply: 100_000 ether,
            minAccreditation: IIdentityRegistry.AccreditationLevel.RETAIL,
            admin: offeringAAdmin,
            issuer: offeringAIssuer,
            compliance: offeringACompliance,
            pauser: offeringAPauser
        });

        vm.prank(deployer);
        address tokenA = factory.createOffering(paramsA);

        IdentityRegistry v2Registry = new IdentityRegistry(factoryAdmin, registrar);

        // No-op registry update rejected
        vm.prank(factoryAdmin);
        vm.expectRevert(abi.encodeWithSelector(RWATokenFactory.RegistryUnchanged.selector, address(registry)));
        factory.setIdentityRegistry(address(registry));

        vm.expectEmit(true, true, true, true);
        emit RWATokenFactory.DefaultRegistryUpdated(address(registry), address(v2Registry), factoryAdmin);

        vm.prank(factoryAdmin);
        factory.setIdentityRegistry(address(v2Registry));

        RWATokenFactory.CreateOfferingParams memory paramsB = RWATokenFactory.CreateOfferingParams({
            name: "Offering B",
            symbol: "OFFB",
            assetId: ASSET_B_ID,
            offeringDocumentURI: "ipfs://QmB",
            maxSupply: 100_000 ether,
            minAccreditation: IIdentityRegistry.AccreditationLevel.RETAIL,
            admin: offeringBAdmin,
            issuer: offeringBIssuer,
            compliance: offeringBCompliance,
            pauser: offeringBPauser
        });

        vm.prank(deployer);
        address tokenB = factory.createOffering(paramsB);

        assertEq(address(RWASecurityToken(tokenA).identityRegistry()), address(registry));
        assertEq(address(RWASecurityToken(tokenB).identityRegistry()), address(v2Registry));
    }

    function test_GetOfferingAtRevertsOutOfBounds() public {
        vm.expectRevert(abi.encodeWithSelector(RWATokenFactory.IndexOutOfBounds.selector, 0, 0));
        factory.getOfferingAt(0);
    }
}
