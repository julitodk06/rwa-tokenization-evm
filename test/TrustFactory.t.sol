// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {TrustRegistry} from "../src/TrustRegistry.sol";
import {ITrustRegistry} from "../src/interfaces/ITrustRegistry.sol";
import {TrustEquityToken} from "../src/TrustEquityToken.sol";
import {TrustFactory} from "../src/TrustFactory.sol";

contract TrustFactoryTest is Test {
    TrustRegistry internal registry;
    TrustFactory internal factory;

    address internal factoryAdmin = makeAddr("factoryAdmin");
    address internal deployer = makeAddr("deployer");
    address internal registrar = makeAddr("registrar");

    address internal trustAAdmin = makeAddr("trustAAdmin");
    address internal trustAIssuer = makeAddr("trustAIssuer");
    address internal trustACompliance = makeAddr("trustACompliance");
    address internal trustAPauser = makeAddr("trustAPauser");

    address internal trustBAdmin = makeAddr("trustBAdmin");
    address internal trustBIssuer = makeAddr("trustBIssuer");
    address internal trustBCompliance = makeAddr("trustBCompliance");
    address internal trustBPauser = makeAddr("trustBPauser");

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    bytes32 internal constant TRUST_A_ID = keccak256("FIDEICOMISO-RESIDENCIAL-NORTE-01");
    bytes32 internal constant TRUST_B_ID = keccak256("FIDEICOMISO-PARQUE-LOGISTICO-02");

    function setUp() public {
        vm.warp(1_750_000_000);
        registry = new TrustRegistry(factoryAdmin, registrar);
        factory = new TrustFactory(address(registry), factoryAdmin, deployer);

        uint64 expiry = uint64(block.timestamp + 365 days);
        vm.startPrank(registrar);
        registry.registerInvestor(
            alice, 32, ITrustRegistry.AccreditationLevel.INSTITUTIONAL, expiry, keccak256("alice-kyc")
        );
        registry.registerInvestor(bob, 840, ITrustRegistry.AccreditationLevel.ACCREDITED, expiry, keccak256("bob-kyc"));
        vm.stopPrank();
    }

    function test_CreateIsolatedTrustsAndEmitIndexedEvents() public {
        TrustFactory.CreateTrustParams memory paramsA = TrustFactory.CreateTrustParams({
            name: "Fideicomiso Residencial Norte",
            symbol: "FRN-01",
            trustId: TRUST_A_ID,
            trustDocumentURI: "ipfs://QmTrustADeed",
            maxSupply: 500_000 ether,
            minAccreditation: ITrustRegistry.AccreditationLevel.ACCREDITED,
            admin: trustAAdmin,
            issuer: trustAIssuer,
            compliance: trustACompliance,
            pauser: trustAPauser
        });

        TrustFactory.CreateTrustParams memory paramsB = TrustFactory.CreateTrustParams({
            name: "Fideicomiso Parque Logistico",
            symbol: "FPL-02",
            trustId: TRUST_B_ID,
            trustDocumentURI: "ipfs://QmTrustBDeed",
            maxSupply: 2_000_000 ether,
            minAccreditation: ITrustRegistry.AccreditationLevel.INSTITUTIONAL,
            admin: trustBAdmin,
            issuer: trustBIssuer,
            compliance: trustBCompliance,
            pauser: trustBPauser
        });

        vm.expectEmit(true, false, true, true);
        emit TrustFactory.TrustDeployed(
            TRUST_A_ID,
            address(0),
            trustAAdmin,
            paramsA.name,
            paramsA.symbol,
            paramsA.maxSupply,
            paramsA.minAccreditation,
            paramsA.trustDocumentURI
        );

        vm.prank(deployer);
        address tokenAAddr = factory.createTrust(paramsA);

        vm.prank(deployer);
        address tokenBAddr = factory.createTrust(paramsB);

        assertTrue(tokenAAddr != tokenBAddr);
        assertEq(factory.getTrustCount(), 2);
        assertEq(factory.trustById(TRUST_A_ID), tokenAAddr);
        assertEq(factory.trustById(TRUST_B_ID), tokenBAddr);
        assertTrue(factory.isRegisteredTrust(tokenAAddr));
        assertTrue(factory.isRegisteredTrust(tokenBAddr));
        assertEq(factory.getTrustAt(0), tokenAAddr);
        assertEq(factory.getTrustAt(1), tokenBAddr);

        address[] memory all = factory.getAllTrusts();
        assertEq(all.length, 2);
        assertEq(all[0], tokenAAddr);
        assertEq(all[1], tokenBAddr);

        TrustEquityToken trustA = TrustEquityToken(tokenAAddr);
        TrustEquityToken trustB = TrustEquityToken(tokenBAddr);

        // Verify isolated compliance state & accreditation thresholds:
        // Bob is ACCREDITED -> eligible for Trust A, rejected on Trust B (requires INSTITUTIONAL)
        vm.prank(trustAIssuer);
        trustA.mint(bob, 10_000 ether);
        assertEq(trustA.balanceOf(bob), 10_000 ether);

        vm.prank(trustBIssuer);
        vm.expectRevert(
            abi.encodeWithSelector(
                TrustEquityToken.InsufficientAccreditation.selector,
                bob,
                ITrustRegistry.AccreditationLevel.ACCREDITED,
                ITrustRegistry.AccreditationLevel.INSTITUTIONAL
            )
        );
        trustB.mint(bob, 10_000 ether);

        // Alice (INSTITUTIONAL) holds both trusts; freezing Alice in Trust A does NOT affect Trust B
        vm.prank(trustAIssuer);
        trustA.mint(alice, 5000 ether);
        vm.prank(trustBIssuer);
        trustB.mint(alice, 5000 ether);

        vm.prank(trustACompliance);
        trustA.freezeAccount(alice);
        assertTrue(trustA.isFrozen(alice));
        assertFalse(trustB.isFrozen(alice));

        // Trust B operations for Alice remain unaffected while Trust A is frozen
        vm.prank(trustBIssuer);
        trustB.mint(alice, 1000 ether);
        assertEq(trustB.balanceOf(alice), 6000 ether);

        // Revoking Alice in the canonical TrustRegistry blocks BOTH Trust A and Trust B immediately
        vm.prank(registrar);
        registry.revokeInvestor(alice, "Global AML alert");
        assertFalse(trustA.canHoldTokens(alice));
        assertFalse(trustB.canHoldTokens(alice));
    }

    function test_FactoryRejectsDuplicateTrustIdAndUnauthorizedDeployer() public {
        TrustFactory.CreateTrustParams memory params = TrustFactory.CreateTrustParams({
            name: "Fideicomiso Residencial Norte",
            symbol: "FRN-01",
            trustId: TRUST_A_ID,
            trustDocumentURI: "ipfs://QmTrustADeed",
            maxSupply: 500_000 ether,
            minAccreditation: ITrustRegistry.AccreditationLevel.ACCREDITED,
            admin: trustAAdmin,
            issuer: trustAIssuer,
            compliance: trustACompliance,
            pauser: trustAPauser
        });

        bytes32 deployerRole = factory.DEPLOYER_ROLE();
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, alice, deployerRole)
        );
        vm.prank(alice);
        factory.createTrust(params);

        vm.prank(deployer);
        address deployed = factory.createTrust(params);

        vm.prank(deployer);
        vm.expectRevert(abi.encodeWithSelector(TrustFactory.TrustAlreadyExists.selector, TRUST_A_ID, deployed));
        factory.createTrust(params);
    }

    function test_FactoryRegistryUpdateAffectsOnlyFutureTrusts() public {
        TrustFactory.CreateTrustParams memory paramsA = TrustFactory.CreateTrustParams({
            name: "Fideicomiso A",
            symbol: "FIDA",
            trustId: TRUST_A_ID,
            trustDocumentURI: "ipfs://QmA",
            maxSupply: 100_000 ether,
            minAccreditation: ITrustRegistry.AccreditationLevel.RETAIL,
            admin: trustAAdmin,
            issuer: trustAIssuer,
            compliance: trustACompliance,
            pauser: trustAPauser
        });

        vm.prank(deployer);
        address tokenA = factory.createTrust(paramsA);

        TrustRegistry v2Registry = new TrustRegistry(factoryAdmin, registrar);

        // No-op registry update rejected
        vm.prank(factoryAdmin);
        vm.expectRevert(abi.encodeWithSelector(TrustFactory.RegistryUnchanged.selector, address(registry)));
        factory.setIdentityRegistry(address(registry));

        vm.expectEmit(true, true, true, true);
        emit TrustFactory.DefaultRegistryUpdated(address(registry), address(v2Registry), factoryAdmin);

        vm.prank(factoryAdmin);
        factory.setIdentityRegistry(address(v2Registry));

        TrustFactory.CreateTrustParams memory paramsB = TrustFactory.CreateTrustParams({
            name: "Fideicomiso B",
            symbol: "FIDB",
            trustId: TRUST_B_ID,
            trustDocumentURI: "ipfs://QmB",
            maxSupply: 100_000 ether,
            minAccreditation: ITrustRegistry.AccreditationLevel.RETAIL,
            admin: trustBAdmin,
            issuer: trustBIssuer,
            compliance: trustBCompliance,
            pauser: trustBPauser
        });

        vm.prank(deployer);
        address tokenB = factory.createTrust(paramsB);

        assertEq(address(TrustEquityToken(tokenA).identityRegistry()), address(registry));
        assertEq(address(TrustEquityToken(tokenB).identityRegistry()), address(v2Registry));
    }

    function test_GetTrustAtRevertsOutOfBounds() public {
        vm.expectRevert(abi.encodeWithSelector(TrustFactory.IndexOutOfBounds.selector, 0, 0));
        factory.getTrustAt(0);
    }
}
