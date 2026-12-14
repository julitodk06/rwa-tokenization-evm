// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {TrustRegistry} from "../src/TrustRegistry.sol";
import {ITrustRegistry} from "../src/interfaces/ITrustRegistry.sol";
import {TrustEquityToken} from "../src/TrustEquityToken.sol";

contract TrustEquityTokenTest is Test {
    TrustRegistry internal registry;
    TrustEquityToken internal token;

    address internal admin = makeAddr("admin");
    address internal registrar = makeAddr("registrar");
    address internal issuer = makeAddr("issuer");
    address internal compliance = makeAddr("compliance");
    address internal pauser = makeAddr("pauser");

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal retailInvestor = makeAddr("retailInvestor");
    address internal unverified = makeAddr("unverified");

    uint16 internal constant AR = 32;
    uint16 internal constant US = 840;
    uint16 internal constant RESTRICTED_JURISDICTION = 408;

    uint256 internal constant MAX_SUPPLY = 1_000_000 ether;
    bytes32 internal constant TRUST_ID = keccak256("FIDEICOMISO-TORRE-NORTE-2026");
    string internal constant TRUST_DOC_URI = "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

    function setUp() public {
        vm.warp(1_750_000_000);
        registry = new TrustRegistry(admin, registrar);

        TrustEquityToken.TrustConfig memory cfg = TrustEquityToken.TrustConfig({
            name: "Fideicomiso Torre Norte Series A",
            symbol: "FTN-A",
            trustId: TRUST_ID,
            trustDocumentURI: TRUST_DOC_URI,
            maxSupply: MAX_SUPPLY,
            identityRegistry: address(registry),
            minAccreditation: ITrustRegistry.AccreditationLevel.ACCREDITED,
            admin: admin,
            issuer: issuer,
            compliance: compliance,
            pauser: pauser
        });

        token = new TrustEquityToken(cfg);

        uint64 expiry = uint64(block.timestamp + 365 days);
        vm.startPrank(registrar);
        registry.registerInvestor(
            alice, AR, ITrustRegistry.AccreditationLevel.ACCREDITED, expiry, keccak256("alice-kyc")
        );
        registry.registerInvestor(
            bob, US, ITrustRegistry.AccreditationLevel.INSTITUTIONAL, expiry, keccak256("bob-kyc")
        );
        registry.registerInvestor(
            retailInvestor, AR, ITrustRegistry.AccreditationLevel.RETAIL, expiry, keccak256("retail-kyc")
        );
        vm.stopPrank();
    }

    function test_MintAndRedeemLifecycle() public {
        uint256 issueAmount = 250_000 ether;

        vm.expectEmit(true, true, false, true);
        emit TrustEquityToken.TokensIssued(alice, issueAmount, issuer);

        vm.prank(issuer);
        token.mint(alice, issueAmount);

        assertEq(token.balanceOf(alice), issueAmount);
        assertEq(token.totalSupply(), issueAmount);
        assertEq(token.remainingSupplyCap(), MAX_SUPPLY - issueAmount);

        uint256 redeemAmount = 100_000 ether;
        vm.expectEmit(true, true, false, true);
        emit TrustEquityToken.TokensRedeemed(alice, redeemAmount, issuer);

        vm.prank(issuer);
        token.burn(alice, redeemAmount);

        assertEq(token.balanceOf(alice), issueAmount - redeemAmount);
        assertEq(token.totalSupply(), issueAmount - redeemAmount);
        assertEq(token.remainingSupplyCap(), MAX_SUPPLY - (issueAmount - redeemAmount));
    }

    function test_MintRevertsWhenExceedingMaxSupply() public {
        vm.prank(issuer);
        token.mint(alice, MAX_SUPPLY - 1 ether);

        vm.prank(issuer);
        vm.expectRevert(
            abi.encodeWithSelector(TrustEquityToken.CapExceeded.selector, MAX_SUPPLY - 1 ether, 2 ether, MAX_SUPPLY)
        );
        token.mint(bob, 2 ether);
    }

    function test_MintRevertsForUnauthorizedOrUnverifiedOrUnderAccredited() public {
        bytes32 issuerRole = token.ISSUER_ROLE();
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, alice, issuerRole)
        );
        vm.prank(alice);
        token.mint(alice, 100 ether);

        vm.prank(issuer);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.InvestorNotVerified.selector, unverified));
        token.mint(unverified, 100 ether);

        vm.prank(issuer);
        vm.expectRevert(
            abi.encodeWithSelector(
                TrustEquityToken.InsufficientAccreditation.selector,
                retailInvestor,
                ITrustRegistry.AccreditationLevel.RETAIL,
                ITrustRegistry.AccreditationLevel.ACCREDITED
            )
        );
        token.mint(retailInvestor, 100 ether);
    }

    function test_SecondaryTransferBetweenWhitelistedInvestors() public {
        vm.prank(issuer);
        token.mint(alice, 50_000 ether);

        vm.prank(alice);
        bool ok = token.transfer(bob, 20_000 ether);
        assertTrue(ok);
        assertEq(token.balanceOf(alice), 30_000 ether);
        assertEq(token.balanceOf(bob), 20_000 ether);

        vm.prank(bob);
        token.approve(alice, 5000 ether);

        vm.prank(alice);
        bool okFrom = token.transferFrom(bob, alice, 5000 ether);
        assertTrue(okFrom);
        assertEq(token.balanceOf(alice), 35_000 ether);
        assertEq(token.balanceOf(bob), 15_000 ether);
    }

    function test_TransferBlockedWhenSenderOrRecipientLacksValidKyc() public {
        vm.prank(issuer);
        token.mint(alice, 10_000 ether);

        // Unverified recipient blocked
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.InvestorNotVerified.selector, unverified));
        bool okUnverified = token.transfer(unverified, 1000 ether);
        assertFalse(okUnverified);

        // Revoked sender blocked
        vm.prank(registrar);
        registry.revokeInvestor(alice, "Compliance review");

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.InvestorNotVerified.selector, alice));
        bool okRevoked = token.transfer(bob, 1000 ether);
        assertFalse(okRevoked);
    }

    function test_ExpiredKycBlocksTransferButAllowsIssuerLiquidationBurn() public {
        vm.prank(issuer);
        token.mint(alice, 10_000 ether);

        // Advance past Alice's KYC expiration
        vm.warp(block.timestamp + 366 days);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.InvestorNotVerified.selector, alice));
        bool okExpired = token.transfer(bob, 1000 ether);
        assertFalse(okExpired);

        // Trustee/issuer can still redeem/liquidate matured trust certificates from non-frozen holder
        vm.prank(issuer);
        token.burn(alice, 10_000 ether);
        assertEq(token.balanceOf(alice), 0);
        assertEq(token.totalSupply(), 0);
    }

    function test_FreezeBlocksMintTransferAndBurnUntilUnfrozen() public {
        vm.prank(issuer);
        token.mint(alice, 10_000 ether);

        vm.prank(compliance);
        token.freezeAccount(alice);
        assertTrue(token.isFrozen(alice));
        assertFalse(token.canHoldTokens(alice));

        // Double freeze reverts
        vm.prank(compliance);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.FreezeStateUnchanged.selector, alice, true));
        token.freezeAccount(alice);

        // Mint to frozen blocked
        vm.prank(issuer);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.AccountFrozen.selector, alice));
        token.mint(alice, 100 ether);

        // Transfer from frozen blocked
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.AccountFrozen.selector, alice));
        bool okFromFrozen = token.transfer(bob, 100 ether);
        assertFalse(okFromFrozen);

        // Transfer to frozen blocked
        vm.prank(issuer);
        token.mint(bob, 1000 ether);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.AccountFrozen.selector, alice));
        bool okToFrozen = token.transfer(alice, 100 ether);
        assertFalse(okToFrozen);

        // Burn from frozen blocked (enforces separation of duties)
        vm.prank(issuer);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.AccountFrozen.selector, alice));
        token.burn(alice, 100 ether);

        // Unfreeze restores operations
        vm.prank(compliance);
        token.unfreezeAccount(alice);
        assertFalse(token.isFrozen(alice));
        assertTrue(token.canHoldTokens(alice));

        vm.prank(alice);
        assertTrue(token.transfer(bob, 500 ether));
        assertEq(token.balanceOf(bob), 1500 ether);
    }

    function test_JurisdictionRestrictionBlocksTransfersAndMinting() public {
        address sanctioned = makeAddr("sanctioned");
        vm.prank(registrar);
        registry.registerInvestor(
            sanctioned,
            RESTRICTED_JURISDICTION,
            ITrustRegistry.AccreditationLevel.INSTITUTIONAL,
            uint64(block.timestamp + 365 days),
            keccak256("sanctioned-kyc")
        );

        // Zero jurisdiction rejected
        vm.prank(compliance);
        vm.expectRevert(TrustEquityToken.InvalidJurisdiction.selector);
        token.setJurisdictionBlocked(0, true);

        vm.expectEmit(true, true, false, true);
        emit TrustEquityToken.JurisdictionRestrictionUpdated(RESTRICTED_JURISDICTION, true, compliance);

        vm.prank(compliance);
        token.setJurisdictionBlocked(RESTRICTED_JURISDICTION, true);
        assertTrue(token.isJurisdictionBlocked(RESTRICTED_JURISDICTION));
        assertFalse(token.canHoldTokens(sanctioned));

        // Redundant no-op block rejected
        vm.prank(compliance);
        vm.expectRevert(
            abi.encodeWithSelector(TrustEquityToken.JurisdictionStateUnchanged.selector, RESTRICTED_JURISDICTION, true)
        );
        token.setJurisdictionBlocked(RESTRICTED_JURISDICTION, true);

        vm.prank(issuer);
        vm.expectRevert(
            abi.encodeWithSelector(TrustEquityToken.JurisdictionBlocked.selector, sanctioned, RESTRICTED_JURISDICTION)
        );
        token.mint(sanctioned, 100 ether);
    }

    function test_ForcedTransferRecoversFrozenAssetsOnlyToVerifiedRecipient() public {
        vm.prank(issuer);
        token.mint(alice, 5000 ether);

        vm.prank(compliance);
        token.freezeAccount(alice);

        // Forced transfer to unverified address MUST STILL revert
        vm.prank(compliance);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.InvestorNotVerified.selector, unverified));
        token.forcedTransfer(alice, unverified, 5000 ether, "Invalid recovery target");

        // Forced transfer to verified Bob succeeds
        vm.expectEmit(true, true, true, true);
        emit TrustEquityToken.ForcedTransferExecuted(alice, bob, 5000 ether, compliance, "Court order #2026-441");

        vm.prank(compliance);
        token.forcedTransfer(alice, bob, 5000 ether, "Court order #2026-441");

        assertEq(token.balanceOf(alice), 0);
        assertEq(token.balanceOf(bob), 5000 ether);
    }

    function test_EmergencyPauseBlocksAllMovements() public {
        vm.prank(issuer);
        token.mint(alice, 5000 ether);

        vm.prank(pauser);
        token.pause();

        vm.prank(issuer);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        token.mint(bob, 1000 ether);

        vm.prank(alice);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        bool okPaused = token.transfer(bob, 100 ether);
        assertFalse(okPaused);

        vm.prank(issuer);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        token.burn(alice, 100 ether);

        vm.prank(pauser);
        token.unpause();

        vm.prank(alice);
        assertTrue(token.transfer(bob, 100 ether));
        assertEq(token.balanceOf(bob), 100 ether);
    }

    function test_AdminUpdatesRegistryAndDocumentURI() public {
        TrustRegistry nextRegistry = new TrustRegistry(admin, registrar);

        // Setting the same registry is rejected to prevent no-op event noise
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.RegistryUnchanged.selector, address(registry)));
        token.setIdentityRegistry(address(registry));

        vm.expectEmit(true, true, true, true);
        emit TrustEquityToken.IdentityRegistryUpdated(address(registry), address(nextRegistry), admin);

        vm.prank(admin);
        token.setIdentityRegistry(address(nextRegistry));
        assertEq(address(token.identityRegistry()), address(nextRegistry));

        // EOA rejected as registry
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.RegistryNotContract.selector, alice));
        token.setIdentityRegistry(alice);

        string memory addendumURI = "ipfs://bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        vm.expectEmit(true, false, false, true);
        emit TrustEquityToken.TrustDocumentURIUpdated(TRUST_DOC_URI, addendumURI, admin);

        vm.prank(admin);
        token.setTrustDocumentURI(addendumURI);
        assertEq(token.trustDocumentURI(), addendumURI);
    }

    // -------------------------------------------------------------------------
    // Fuzz Tests (Security Invariants)
    // -------------------------------------------------------------------------

    /// @notice Fuzz invariant: `totalSupply()` can NEVER exceed `MAX_SUPPLY` under any mint sequence,
    ///         including overflow-boundary values.
    function testFuzz_NeverExceedsMaxSupply(uint256 firstMint, uint256 secondMint) public {
        uint256 boundedFirst = bound(firstMint, 1, MAX_SUPPLY);

        vm.prank(issuer);
        token.mint(alice, boundedFirst);
        assertLe(token.totalSupply(), MAX_SUPPLY);

        uint256 remaining = MAX_SUPPLY - boundedFirst;

        if (secondMint == 0) {
            vm.prank(issuer);
            vm.expectRevert(TrustEquityToken.ZeroAmount.selector);
            token.mint(bob, secondMint);
        } else if (secondMint <= remaining) {
            vm.prank(issuer);
            token.mint(bob, secondMint);
            assertEq(token.totalSupply(), boundedFirst + secondMint);
            assertLe(token.totalSupply(), MAX_SUPPLY);
        } else {
            vm.prank(issuer);
            vm.expectRevert(
                abi.encodeWithSelector(TrustEquityToken.CapExceeded.selector, boundedFirst, secondMint, MAX_SUPPLY)
            );
            token.mint(bob, secondMint);
            assertEq(token.totalSupply(), boundedFirst);
        }
    }

    /// @notice Fuzz invariant: no unverified address can EVER receive tokens via `mint`, `transfer`,
    ///         or `forcedTransfer`.
    function testFuzz_UnverifiedAccountCanNeverReceiveTokens(address randomRecipient, uint256 rawAmount) public {
        vm.assume(randomRecipient != address(0));
        vm.assume(!registry.isVerified(randomRecipient));

        uint256 amount = bound(rawAmount, 1, MAX_SUPPLY);

        // 1. Mint to unverified recipient must revert
        vm.prank(issuer);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.InvestorNotVerified.selector, randomRecipient));
        token.mint(randomRecipient, amount);
        assertEq(token.balanceOf(randomRecipient), 0);

        // 2. Secondary transfer from verified Alice to unverified recipient must revert
        vm.prank(issuer);
        token.mint(alice, amount);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.InvestorNotVerified.selector, randomRecipient));
        bool okTransfer = token.transfer(randomRecipient, amount);
        assertFalse(okTransfer);
        assertEq(token.balanceOf(randomRecipient), 0);

        // 3. Even compliance forcedTransfer to unverified recipient must revert
        vm.prank(compliance);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.InvestorNotVerified.selector, randomRecipient));
        token.forcedTransfer(alice, randomRecipient, amount, "Fuzz compliance check");
        assertEq(token.balanceOf(randomRecipient), 0);
    }

    /// @notice Fuzz invariant: once an account is frozen, no mint, secondary transfer, or redemption
    ///         can mutate its balance until compliance unfreezes it.
    function testFuzz_FrozenAccountBalanceIsImmutable(uint256 initialBalance, uint256 attemptedMove) public {
        uint256 minted = bound(initialBalance, 1, MAX_SUPPLY / 2);
        uint256 moveAmount = bound(attemptedMove, 1, minted);

        vm.prank(issuer);
        token.mint(alice, minted);
        vm.prank(issuer);
        token.mint(bob, minted);

        vm.prank(compliance);
        token.freezeAccount(alice);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.AccountFrozen.selector, alice));
        bool okOut = token.transfer(bob, moveAmount);
        assertFalse(okOut);

        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.AccountFrozen.selector, alice));
        bool okIn = token.transfer(alice, moveAmount);
        assertFalse(okIn);

        vm.prank(issuer);
        vm.expectRevert(abi.encodeWithSelector(TrustEquityToken.AccountFrozen.selector, alice));
        token.burn(alice, moveAmount);

        assertEq(token.balanceOf(alice), minted);
    }
}
