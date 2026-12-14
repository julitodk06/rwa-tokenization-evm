// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {IIdentityRegistry} from "../src/interfaces/IIdentityRegistry.sol";
import {RWASecurityToken} from "../src/RWASecurityToken.sol";
import {YieldDistributor} from "../src/YieldDistributor.sol";

/// @dev Minimal 6-decimal USDC mock for rent/coupon distribution testing.
contract MockUSDC is ERC20 {
    constructor() ERC20("USD Coin Mock", "USDC") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @dev Fee-on-transfer ERC-20 mock verifying `YieldDistributor` rejects unsupported payout tokens.
contract MockFeeToken is ERC20 {
    constructor() ERC20("Fee Token", "FEE") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function _update(address from, address to, uint256 value) internal override {
        if (from != address(0) && to != address(0)) {
            uint256 fee = value / 100;
            super._update(from, address(0), fee);
            super._update(from, to, value - fee);
        } else {
            super._update(from, to, value);
        }
    }
}

contract YieldDistributorTest is Test {
    IdentityRegistry internal registry;
    RWASecurityToken internal securityToken;
    YieldDistributor internal distributor;
    MockUSDC internal usdc;

    address internal admin = makeAddr("admin");
    address internal registrar = makeAddr("registrar");
    address internal issuer = makeAddr("issuer");
    address internal compliance = makeAddr("compliance");
    address internal pauser = makeAddr("pauser");
    address internal yieldManager = makeAddr("yieldManager");
    address internal treasury = makeAddr("treasury");

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal charlie = makeAddr("charlie");

    uint256 internal constant MAX_SUPPLY = 1_000_000 ether;

    function setUp() public {
        vm.warp(1_750_000_000);
        registry = new IdentityRegistry(admin, registrar);
        usdc = new MockUSDC();

        RWASecurityToken.TokenConfig memory cfg = RWASecurityToken.TokenConfig({
            name: "Torre Norte Real Estate Series A",
            symbol: "TNR-A",
            assetId: keccak256("RWA-TORRE-NORTE-2026"),
            offeringDocumentURI: "ipfs://QmDeed",
            maxSupply: MAX_SUPPLY,
            identityRegistry: address(registry),
            minAccreditation: IIdentityRegistry.AccreditationLevel.ACCREDITED,
            admin: admin,
            issuer: issuer,
            compliance: compliance,
            pauser: pauser
        });

        securityToken = new RWASecurityToken(cfg);
        distributor = new YieldDistributor(address(securityToken), admin, yieldManager, pauser);

        // Admin grants SNAPSHOT_ROLE on RWASecurityToken to YieldDistributor
        bytes32 snapshotRole = securityToken.SNAPSHOT_ROLE();
        vm.prank(admin);
        securityToken.grantRole(snapshotRole, address(distributor));

        uint64 expiry = uint64(block.timestamp + 365 days);
        vm.startPrank(registrar);
        registry.registerInvestor(
            alice, 32, IIdentityRegistry.AccreditationLevel.ACCREDITED, expiry, keccak256("alice-kyc")
        );
        registry.registerInvestor(
            bob, 840, IIdentityRegistry.AccreditationLevel.INSTITUTIONAL, expiry, keccak256("bob-kyc")
        );
        registry.registerInvestor(
            charlie, 724, IIdentityRegistry.AccreditationLevel.ACCREDITED, expiry, keccak256("charlie-kyc")
        );
        vm.stopPrank();

        // Issue 75% to Alice, 25% to Bob
        vm.startPrank(issuer);
        securityToken.mint(alice, 75_000 ether);
        securityToken.mint(bob, 25_000 ether);
        vm.stopPrank();
    }

    function test_ProRataDistributionAndPostSnapshotTransferPreventsDoubleClaim() public {
        uint256 rentPool = 10_000 * 1e6; // 10,000 USDC
        uint64 deadline = uint64(vm.getBlockTimestamp() + 180 days);

        usdc.mint(yieldManager, rentPool);
        vm.startPrank(yieldManager);
        usdc.approve(address(distributor), rentPool);

        vm.expectEmit(true, true, true, true);
        emit YieldDistributor.DistributionCreated(
            1, address(usdc), 1, rentPool, 100_000 ether, deadline, "ipfs://QmRentQ1", yieldManager
        );
        uint256 distId = distributor.createDistribution(address(usdc), rentPool, deadline, "ipfs://QmRentQ1");
        vm.stopPrank();

        assertEq(distId, 1);
        assertEq(distributor.distributionCount(), 1);
        assertEq(securityToken.balanceOfAt(alice, 1), 75_000 ether);
        assertEq(securityToken.balanceOfAt(bob, 1), 25_000 ether);
        assertEq(securityToken.balanceOfAt(charlie, 1), 0);

        // Alice transfers ALL her tokens to Charlie AFTER snapshot 1 is sealed
        vm.prank(alice);
        assertTrue(securityToken.transfer(charlie, 75_000 ether));

        // Charlie CANNOT claim distribution 1 (balance was 0 at snapshot 1)
        assertEq(distributor.claimableAmount(distId, charlie), 0);
        vm.prank(charlie);
        vm.expectRevert(abi.encodeWithSelector(YieldDistributor.NothingToClaim.selector, distId, charlie));
        distributor.claim(distId);

        // Alice STILL claims her 75% (7,500 USDC) and Bob claims his 25% (2,500 USDC)
        assertEq(distributor.claimableAmount(distId, alice), 7500 * 1e6);
        assertEq(distributor.claimableAmount(distId, bob), 2500 * 1e6);

        vm.expectEmit(true, true, true, true);
        emit YieldDistributor.YieldClaimed(distId, alice, address(usdc), 7500 * 1e6);
        vm.prank(alice);
        uint256 alicePayout = distributor.claim(distId);
        assertEq(alicePayout, 7500 * 1e6);
        assertEq(usdc.balanceOf(alice), 7500 * 1e6);

        // Alice cannot double-claim
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(YieldDistributor.AlreadyClaimed.selector, distId, alice));
        distributor.claim(distId);

        vm.prank(bob);
        uint256 bobPayout = distributor.claim(distId);
        assertEq(bobPayout, 2500 * 1e6);
        assertEq(usdc.balanceOf(bob), 2500 * 1e6);

        // Second distribution round reflects Charlie's new 75% ownership
        usdc.mint(yieldManager, rentPool);
        vm.startPrank(yieldManager);
        usdc.approve(address(distributor), rentPool);
        uint256 dist2 = distributor.createDistribution(address(usdc), rentPool, deadline, "ipfs://QmRentQ2");
        vm.stopPrank();

        assertEq(distributor.claimableAmount(dist2, alice), 0);
        assertEq(distributor.claimableAmount(dist2, charlie), 7500 * 1e6);
        assertEq(distributor.claimableAmount(dist2, bob), 2500 * 1e6);
    }

    function test_FrozenAccountCannotClaimUntilUnfrozen() public {
        uint256 rentPool = 4000 * 1e6;
        uint64 deadline = uint64(vm.getBlockTimestamp() + 90 days);

        usdc.mint(yieldManager, rentPool);
        vm.startPrank(yieldManager);
        usdc.approve(address(distributor), rentPool);
        uint256 distId = distributor.createDistribution(address(usdc), rentPool, deadline, "ipfs://QmRent");
        vm.stopPrank();

        vm.prank(compliance);
        securityToken.freezeAccount(alice);

        assertEq(distributor.claimableAmount(distId, alice), 0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(YieldDistributor.AccountFrozen.selector, alice));
        distributor.claim(distId);

        vm.prank(compliance);
        securityToken.unfreezeAccount(alice);

        vm.prank(alice);
        assertEq(distributor.claim(distId), 3000 * 1e6);
    }

    function test_SweepUnclaimedAfterDeadline() public {
        uint256 rentPool = 10_000 * 1e6;
        uint64 deadline = uint64(vm.getBlockTimestamp() + 30 days);

        usdc.mint(yieldManager, rentPool);
        vm.startPrank(yieldManager);
        usdc.approve(address(distributor), rentPool);
        uint256 distId = distributor.createDistribution(address(usdc), rentPool, deadline, "ipfs://QmRent");
        vm.stopPrank();

        // Only Bob claims (2,500 USDC); Alice never claims (7,500 USDC left)
        vm.prank(bob);
        distributor.claim(distId);

        // Cannot sweep before deadline
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(
                YieldDistributor.ClaimWindowStillOpen.selector, distId, deadline, vm.getBlockTimestamp()
            )
        );
        distributor.sweepUnclaimed(distId, treasury);

        // Advance past deadline
        vm.warp(deadline + 1);

        // Late claim by Alice rejected
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(YieldDistributor.ClaimWindowClosed.selector, distId, deadline, deadline + 1)
        );
        distributor.claim(distId);

        // Admin sweeps remaining 7,500 USDC to treasury
        vm.expectEmit(true, true, true, true);
        emit YieldDistributor.UnclaimedYieldSwept(distId, treasury, address(usdc), 7500 * 1e6, admin);

        vm.prank(admin);
        uint256 swept = distributor.sweepUnclaimed(distId, treasury);
        assertEq(swept, 7500 * 1e6);
        assertEq(usdc.balanceOf(treasury), 7500 * 1e6);

        // Double sweep rejected
        vm.prank(admin);
        vm.expectRevert(abi.encodeWithSelector(YieldDistributor.AlreadySwept.selector, distId));
        distributor.sweepUnclaimed(distId, treasury);
    }

    function test_RejectsFeeOnTransferTokensAndRespectsPause() public {
        MockFeeToken feeToken = new MockFeeToken();
        uint256 amount = 1000 ether;
        uint64 deadline = uint64(vm.getBlockTimestamp() + 30 days);

        feeToken.mint(yieldManager, amount);
        vm.startPrank(yieldManager);
        feeToken.approve(address(distributor), amount);
        vm.expectRevert(
            abi.encodeWithSelector(YieldDistributor.FeeOnTransferNotSupported.selector, amount, amount - (amount / 100))
        );
        distributor.createDistribution(address(feeToken), amount, deadline, "ipfs://QmFee");
        vm.stopPrank();

        // Emergency pause blocks distribution creation
        vm.prank(pauser);
        distributor.pause();

        usdc.mint(yieldManager, 1000 * 1e6);
        vm.startPrank(yieldManager);
        usdc.approve(address(distributor), 1000 * 1e6);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        distributor.createDistribution(address(usdc), 1000 * 1e6, deadline, "ipfs://QmPaused");
        vm.stopPrank();
    }

    function testFuzz_TotalClaimedNeverExceedsFundedPool(uint256 rawPool, uint256 rawAliceShare) public {
        uint256 pool = bound(rawPool, 100, 1_000_000_000 * 1e6);
        uint256 extraMint = bound(rawAliceShare, 1, MAX_SUPPLY - securityToken.totalSupply());

        vm.prank(issuer);
        securityToken.mint(charlie, extraMint);

        uint64 deadline = uint64(vm.getBlockTimestamp() + 30 days);
        usdc.mint(yieldManager, pool);
        vm.startPrank(yieldManager);
        usdc.approve(address(distributor), pool);
        uint256 distId = distributor.createDistribution(address(usdc), pool, deadline, "ipfs://QmFuzz");
        vm.stopPrank();

        uint256 totalPaid = 0;
        if (distributor.claimableAmount(distId, alice) > 0) {
            vm.prank(alice);
            totalPaid += distributor.claim(distId);
        }
        if (distributor.claimableAmount(distId, bob) > 0) {
            vm.prank(bob);
            totalPaid += distributor.claim(distId);
        }
        if (distributor.claimableAmount(distId, charlie) > 0) {
            vm.prank(charlie);
            totalPaid += distributor.claim(distId);
        }

        // Rounding down guarantees protocol solvency: totalPaid <= funded pool always holds
        assertLe(totalPaid, pool);
        assertEq(distributor.getDistribution(distId).totalClaimed, totalPaid);
    }
}
