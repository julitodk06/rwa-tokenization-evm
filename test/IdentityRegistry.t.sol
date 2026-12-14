// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {IIdentityRegistry} from "../src/interfaces/IIdentityRegistry.sol";

contract IdentityRegistryTest is Test {
    IdentityRegistry internal registry;

    address internal admin = makeAddr("admin");
    address internal registrar = makeAddr("registrar");
    address internal unauthorized = makeAddr("unauthorized");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    uint16 internal constant AR = 32;
    uint16 internal constant US = 840;
    uint64 internal constant ONE_YEAR = 365 days;
    bytes32 internal constant ALICE_HASH = keccak256("kyc-dossier-alice-v1");
    bytes32 internal constant BOB_HASH = keccak256("kyc-dossier-bob-v1");

    function setUp() public {
        vm.warp(1_750_000_000);
        registry = new IdentityRegistry(admin, registrar);
    }

    function test_ConstructorRevertsOnZeroAddresses() public {
        vm.expectRevert(IIdentityRegistry.ZeroAddress.selector);
        new IdentityRegistry(address(0), registrar);

        vm.expectRevert(IIdentityRegistry.ZeroAddress.selector);
        new IdentityRegistry(admin, address(0));
    }

    function test_RegisterInvestorSuccess() public {
        uint64 expiry = uint64(block.timestamp + ONE_YEAR);

        vm.expectEmit(true, true, true, true);
        emit IIdentityRegistry.InvestorRegistered(
            alice, AR, registrar, IIdentityRegistry.AccreditationLevel.ACCREDITED, expiry, ALICE_HASH
        );

        vm.prank(registrar);
        registry.registerInvestor(alice, AR, IIdentityRegistry.AccreditationLevel.ACCREDITED, expiry, ALICE_HASH);

        assertTrue(registry.isVerified(alice));
        assertTrue(registry.isVerifiedWithMinimumTier(alice, IIdentityRegistry.AccreditationLevel.RETAIL));
        assertTrue(registry.isVerifiedWithMinimumTier(alice, IIdentityRegistry.AccreditationLevel.ACCREDITED));
        assertFalse(registry.isVerifiedWithMinimumTier(alice, IIdentityRegistry.AccreditationLevel.INSTITUTIONAL));

        IIdentityRegistry.InvestorIdentity memory id = registry.getIdentity(alice);
        assertTrue(id.isVerified);
        assertEq(id.jurisdiction, AR);
        assertEq(uint8(id.accreditation), uint8(IIdentityRegistry.AccreditationLevel.ACCREDITED));
        assertEq(id.expiresAt, expiry);
        assertEq(id.identityHash, ALICE_HASH);
    }

    function test_RegisterInvestorValidationGuards() public {
        uint64 expiry = uint64(block.timestamp + ONE_YEAR);

        bytes32 registrarRole = registry.REGISTRAR_ROLE();
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, unauthorized, registrarRole
            )
        );
        vm.prank(unauthorized);
        registry.registerInvestor(alice, AR, IIdentityRegistry.AccreditationLevel.RETAIL, expiry, ALICE_HASH);

        vm.startPrank(registrar);

        vm.expectRevert(IIdentityRegistry.ZeroAddress.selector);
        registry.registerInvestor(address(0), AR, IIdentityRegistry.AccreditationLevel.RETAIL, expiry, ALICE_HASH);

        vm.expectRevert(IIdentityRegistry.InvalidJurisdiction.selector);
        registry.registerInvestor(alice, 0, IIdentityRegistry.AccreditationLevel.RETAIL, expiry, ALICE_HASH);

        vm.expectRevert(IIdentityRegistry.InvalidAccreditationLevel.selector);
        registry.registerInvestor(alice, AR, IIdentityRegistry.AccreditationLevel.NONE, expiry, ALICE_HASH);

        vm.expectRevert(
            abi.encodeWithSelector(
                IIdentityRegistry.InvalidExpiration.selector, uint64(block.timestamp), block.timestamp
            )
        );
        registry.registerInvestor(
            alice, AR, IIdentityRegistry.AccreditationLevel.RETAIL, uint64(block.timestamp), ALICE_HASH
        );

        vm.expectRevert(IIdentityRegistry.InvalidIdentityHash.selector);
        registry.registerInvestor(alice, AR, IIdentityRegistry.AccreditationLevel.RETAIL, expiry, bytes32(0));

        vm.stopPrank();
    }

    function test_BatchRegisterInvestors() public {
        uint64 expiry = uint64(block.timestamp + ONE_YEAR);

        address[] memory investors = new address[](2);
        investors[0] = alice;
        investors[1] = bob;

        uint16[] memory jurisdictions = new uint16[](2);
        jurisdictions[0] = AR;
        jurisdictions[1] = US;

        IIdentityRegistry.AccreditationLevel[] memory tiers = new IIdentityRegistry.AccreditationLevel[](2);
        tiers[0] = IIdentityRegistry.AccreditationLevel.ACCREDITED;
        tiers[1] = IIdentityRegistry.AccreditationLevel.INSTITUTIONAL;

        uint64[] memory expirations = new uint64[](2);
        expirations[0] = expiry;
        expirations[1] = expiry + 30 days;

        bytes32[] memory hashes = new bytes32[](2);
        hashes[0] = ALICE_HASH;
        hashes[1] = BOB_HASH;

        vm.prank(registrar);
        registry.batchRegisterInvestors(investors, jurisdictions, tiers, expirations, hashes);

        assertTrue(registry.isVerified(alice));
        assertTrue(registry.isVerified(bob));
        assertTrue(registry.isVerifiedWithMinimumTier(bob, IIdentityRegistry.AccreditationLevel.INSTITUTIONAL));
    }

    function test_BatchRegisterRevertsOnMismatchOrEmpty() public {
        address[] memory empty = new address[](0);
        uint16[] memory emptyJ = new uint16[](0);
        IIdentityRegistry.AccreditationLevel[] memory emptyT = new IIdentityRegistry.AccreditationLevel[](0);
        uint64[] memory emptyE = new uint64[](0);
        bytes32[] memory emptyH = new bytes32[](0);

        vm.prank(registrar);
        vm.expectRevert(IIdentityRegistry.ArrayLengthMismatch.selector);
        registry.batchRegisterInvestors(empty, emptyJ, emptyT, emptyE, emptyH);

        address[] memory oneAddr = new address[](1);
        oneAddr[0] = alice;

        vm.prank(registrar);
        vm.expectRevert(IIdentityRegistry.ArrayLengthMismatch.selector);
        registry.batchRegisterInvestors(oneAddr, emptyJ, emptyT, emptyE, emptyH);
    }

    function test_KycExpirationBoundaryAndRenewal() public {
        uint64 initialExpiry = uint64(vm.getBlockTimestamp() + 30 days);
        vm.prank(registrar);
        registry.registerInvestor(alice, AR, IIdentityRegistry.AccreditationLevel.ACCREDITED, initialExpiry, ALICE_HASH);

        vm.warp(initialExpiry - 1);
        assertTrue(registry.isVerified(alice));

        vm.warp(initialExpiry);
        assertFalse(registry.isVerified(alice));
        assertFalse(registry.isVerifiedWithMinimumTier(alice, IIdentityRegistry.AccreditationLevel.RETAIL));

        uint64 renewedExpiry = uint64(vm.getBlockTimestamp() + ONE_YEAR);
        bytes32 renewedHash = keccak256("kyc-dossier-alice-v2");

        vm.expectEmit(true, true, false, true);
        emit IIdentityRegistry.InvestorKycRenewed(alice, registrar, initialExpiry, renewedExpiry, renewedHash);

        vm.prank(registrar);
        registry.renewKyc(alice, renewedExpiry, renewedHash);

        assertTrue(registry.isVerified(alice));
        assertEq(registry.getIdentity(alice).identityHash, renewedHash);
    }

    function test_RevokeInvestor() public {
        uint64 expiry = uint64(block.timestamp + ONE_YEAR);
        vm.prank(registrar);
        registry.registerInvestor(alice, AR, IIdentityRegistry.AccreditationLevel.ACCREDITED, expiry, ALICE_HASH);

        vm.expectEmit(true, true, false, true);
        emit IIdentityRegistry.InvestorRevoked(alice, registrar, "Sanctions screening hit");

        vm.prank(registrar);
        registry.revokeInvestor(alice, "Sanctions screening hit");

        assertFalse(registry.isVerified(alice));

        vm.prank(registrar);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.InvestorNotRegistered.selector, alice));
        registry.revokeInvestor(alice, "Duplicate revocation");
    }
}
