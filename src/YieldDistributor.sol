// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {RWASecurityToken} from "./RWASecurityToken.sol";

/// @title YieldDistributor
/// @author Julio Antonio Villalobo
/// @notice Pull-over-push institutional rent, coupon, and dividend distributor for `RWASecurityToken` holders.
/// @dev Eliminates O(N) push-loop gas DoS and post-record-date double-claim attacks by atomically sealing
///      an immutable snapshot on `RWASecurityToken` when a distribution round is funded:
///      - Funding (`createDistribution`): O(1) gas; transfers ERC-20 payout (e.g., USDC) via `SafeERC20`,
///        verifies zero fee-on-transfer discrepancy, and records exact snapshot supply.
///      - Claiming (`claim`): O(log K) checkpoint lookup; calculates pro-rata payout via `Math.mulDiv`
///        (rounding down to preserve protocol solvency), blocks frozen accounts, and enforces CEI + `nonReentrant`.
///      - Sweeping (`sweepUnclaimed`): allows `DEFAULT_ADMIN_ROLE` to recover unclaimed funds back to
///        treasury strictly after the statutory `claimDeadline`.
contract YieldDistributor is AccessControl, Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;

    /// @notice Role authorized to fund and open new rent/coupon distribution rounds.
    bytes32 public constant DISTRIBUTOR_ROLE = keccak256("DISTRIBUTOR_ROLE");

    /// @notice Role authorized to trigger emergency circuit-breaker pauses on distributions and claims.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    /// @notice Metadata and accounting state for a single rent/coupon distribution round.
    /// @param paymentToken ERC-20 stablecoin or settlement token used for payouts (e.g., USDC).
    /// @param snapshotId Sealed `RWASecurityToken` snapshot ID locking historical holder balances.
    /// @param totalAmount Total payment tokens funded into this round.
    /// @param totalClaimed Cumulative payment tokens claimed by holders so far.
    /// @param snapshotSupply Total `RWASecurityToken` supply at `snapshotId`.
    /// @param createdAt UNIX timestamp when the round was funded.
    /// @param claimDeadline UNIX timestamp after which claims close and unclaimed funds may be swept.
    /// @param swept Whether unclaimed remainder has been swept to treasury after `claimDeadline`.
    /// @param reportURI Off-chain URI / IPFS CID referencing the audited rental/distribution statement.
    struct Distribution {
        address paymentToken;
        uint256 snapshotId;
        uint256 totalAmount;
        uint256 totalClaimed;
        uint256 snapshotSupply;
        uint64 createdAt;
        uint64 claimDeadline;
        bool swept;
        string reportURI;
    }

    /// @notice Linked permissioned RWA security token whose holders receive pro-rata distributions.
    RWASecurityToken public immutable SECURITY_TOKEN;

    /// @dev Sequential 1-based counter of funded distribution rounds.
    uint256 private _distributionCount;

    /// @dev Distribution accounting keyed by 1-based `distributionId`.
    mapping(uint256 distributionId => Distribution data) private _distributions;

    /// @dev Tracks whether a holder has already claimed a given distribution round.
    mapping(uint256 distributionId => mapping(address account => bool claimed)) public hasClaimed;

    /// @notice Emitted when a new rent/coupon distribution round is funded and snapshotted.
    event DistributionCreated(
        uint256 indexed distributionId,
        address indexed paymentToken,
        uint256 indexed snapshotId,
        uint256 totalAmount,
        uint256 snapshotSupply,
        uint64 claimDeadline,
        string reportURI,
        address distributor
    );

    /// @notice Emitted when an eligible holder claims their pro-rata yield payout.
    event YieldClaimed(
        uint256 indexed distributionId, address indexed account, address indexed paymentToken, uint256 payout
    );

    /// @notice Emitted when unclaimed funds (including rounding dust) are swept after `claimDeadline`.
    event UnclaimedYieldSwept(
        uint256 indexed distributionId,
        address indexed treasury,
        address indexed paymentToken,
        uint256 amount,
        address sweptBy
    );

    /// @notice Reverted when a required address parameter is `address(0)`.
    error ZeroAddress();

    /// @notice Reverted when a supplied token or contract address has no bytecode.
    error AddressNotContract(address target);

    /// @notice Reverted when funding amount is zero.
    error ZeroAmount();

    /// @notice Reverted when `claimDeadline` is not strictly in the future.
    error InvalidDeadline(uint64 providedDeadline, uint256 currentTimestamp);

    /// @notice Reverted when creating a distribution while `RWASecurityToken.totalSupply()` is zero.
    error ZeroSnapshotSupply();

    /// @notice Reverted when a payment token charges a transfer fee, breaking exact accounting.
    error FeeOnTransferNotSupported(uint256 expectedAmount, uint256 receivedAmount);

    /// @notice Reverted when querying or interacting with a non-existent distribution ID.
    error InvalidDistributionId(uint256 distributionId);

    /// @notice Reverted when an account tries to claim a distribution round twice.
    error AlreadyClaimed(uint256 distributionId, address account);

    /// @notice Reverted when attempting to claim after `claimDeadline` or after funds were swept.
    error ClaimWindowClosed(uint256 distributionId, uint64 claimDeadline, uint256 currentTimestamp);

    /// @notice Reverted when attempting to sweep unclaimed funds before `claimDeadline` has elapsed.
    error ClaimWindowStillOpen(uint256 distributionId, uint64 claimDeadline, uint256 currentTimestamp);

    /// @notice Reverted when a distribution's unclaimed remainder was already swept.
    error AlreadySwept(uint256 distributionId);

    /// @notice Reverted when a frozen holder attempts to claim yield.
    error AccountFrozen(address account);

    /// @notice Reverted when a holder had zero balance at snapshot or pro-rata payout rounds to zero.
    error NothingToClaim(uint256 distributionId, address account);

    /// @notice Deploys the yield distributor linked to a specific `RWASecurityToken`.
    /// @dev After deployment, `DEFAULT_ADMIN_ROLE` on `securityToken_` must grant `SNAPSHOT_ROLE`
    ///      to this contract so it can atomically seal snapshots during `createDistribution`.
    /// @param securityToken_ Address of the deployed `RWASecurityToken`.
    /// @param admin Address granted `DEFAULT_ADMIN_ROLE`.
    /// @param distributor Address granted `DISTRIBUTOR_ROLE`.
    /// @param pauser Address granted `PAUSER_ROLE`.
    constructor(address securityToken_, address admin, address distributor, address pauser) {
        if (securityToken_ == address(0) || admin == address(0) || distributor == address(0) || pauser == address(0)) {
            revert ZeroAddress();
        }
        if (securityToken_.code.length == 0) revert AddressNotContract(securityToken_);

        SECURITY_TOKEN = RWASecurityToken(securityToken_);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(DISTRIBUTOR_ROLE, distributor);
        _grantRole(PAUSER_ROLE, pauser);
    }

    /// @notice Funds a new rent/coupon distribution round and atomically seals a token snapshot.
    /// @param paymentToken ERC-20 payout token (e.g., USDC) approved for transfer by `msg.sender`.
    /// @param amount Exact amount of `paymentToken` to distribute pro-rata.
    /// @param claimDeadline Future UNIX timestamp after which unclaimed funds may be swept.
    /// @param reportURI Off-chain URI / IPFS CID for the financial distribution report.
    /// @return distributionId Newly assigned 1-based distribution identifier.
    // forge-lint: disable-next-item(reentrancy-events)
    function createDistribution(address paymentToken, uint256 amount, uint64 claimDeadline, string calldata reportURI)
        external
        nonReentrant
        onlyRole(DISTRIBUTOR_ROLE)
        whenNotPaused
        returns (uint256 distributionId)
    {
        if (paymentToken == address(0)) revert ZeroAddress();
        if (paymentToken.code.length == 0) revert AddressNotContract(paymentToken);
        if (amount == 0) revert ZeroAmount();
        // forge-lint: disable-next-line(block-timestamp) -- multi-month claim window is insensitive to ~12s drift
        if (claimDeadline <= block.timestamp) revert InvalidDeadline(claimDeadline, block.timestamp);

        // Seal snapshot atomically on the trusted linked RWASecurityToken.
        uint256 snapshotId = SECURITY_TOKEN.createSnapshot();
        uint256 snapshotSupply = SECURITY_TOKEN.totalSupplyAt(snapshotId);
        if (snapshotSupply == 0) revert ZeroSnapshotSupply();

        // Pull payment tokens via SafeERC20 and reject fee-on-transfer tokens.
        IERC20 token = IERC20(paymentToken);
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = token.balanceOf(address(this)) - balanceBefore;
        if (received != amount) revert FeeOnTransferNotSupported(amount, received);

        unchecked {
            distributionId = ++_distributionCount;
        }

        _distributions[distributionId] = Distribution({
            paymentToken: paymentToken,
            snapshotId: snapshotId,
            totalAmount: amount,
            totalClaimed: 0,
            snapshotSupply: snapshotSupply,
            createdAt: SafeCast.toUint64(block.timestamp),
            claimDeadline: claimDeadline,
            swept: false,
            reportURI: reportURI
        });

        emit DistributionCreated(
            distributionId, paymentToken, snapshotId, amount, snapshotSupply, claimDeadline, reportURI, msg.sender
        );
    }

    /// @notice Claims the caller's pro-rata yield payout for a funded distribution round.
    /// @dev Enforces non-frozen compliance status, single-claim guarantee, active claim window,
    ///      and strict Checks-Effects-Interactions ordering.
    /// @param distributionId Identifier of the distribution round to claim.
    /// @return payout Amount of `paymentToken` transferred to `msg.sender`.
    // forge-lint: disable-next-item(reentrancy-events)
    function claim(uint256 distributionId) external nonReentrant whenNotPaused returns (uint256 payout) {
        if (distributionId == 0 || distributionId > _distributionCount) {
            revert InvalidDistributionId(distributionId);
        }

        Distribution storage dist = _distributions[distributionId];
        // forge-lint: disable-next-line(block-timestamp) -- multi-month claim window is insensitive to ~12s drift
        if (dist.swept || block.timestamp > dist.claimDeadline) {
            revert ClaimWindowClosed(distributionId, dist.claimDeadline, block.timestamp);
        }
        if (hasClaimed[distributionId][msg.sender]) revert AlreadyClaimed(distributionId, msg.sender);
        if (SECURITY_TOKEN.isFrozen(msg.sender)) revert AccountFrozen(msg.sender);

        uint256 holderBalance = SECURITY_TOKEN.balanceOfAt(msg.sender, dist.snapshotId);
        if (holderBalance == 0) revert NothingToClaim(distributionId, msg.sender);

        payout = Math.mulDiv(dist.totalAmount, holderBalance, dist.snapshotSupply);
        if (payout == 0) revert NothingToClaim(distributionId, msg.sender);

        // Effects before external ERC-20 transfer
        hasClaimed[distributionId][msg.sender] = true;
        dist.totalClaimed += payout;

        // Interaction
        IERC20(dist.paymentToken).safeTransfer(msg.sender, payout);
        emit YieldClaimed(distributionId, msg.sender, dist.paymentToken, payout);
    }

    /// @notice Sweeps unclaimed yield (including rounding dust) to `treasury` after `claimDeadline`.
    /// @param distributionId Identifier of the expired distribution round.
    /// @param treasury Destination address receiving unclaimed funds.
    /// @return sweptAmount Exact amount of `paymentToken` transferred to `treasury`.
    // forge-lint: disable-next-item(reentrancy-events)
    function sweepUnclaimed(uint256 distributionId, address treasury)
        external
        nonReentrant
        onlyRole(DEFAULT_ADMIN_ROLE)
        returns (uint256 sweptAmount)
    {
        if (distributionId == 0 || distributionId > _distributionCount) {
            revert InvalidDistributionId(distributionId);
        }
        if (treasury == address(0)) revert ZeroAddress();

        Distribution storage dist = _distributions[distributionId];
        if (dist.swept) revert AlreadySwept(distributionId);
        // forge-lint: disable-next-line(block-timestamp) -- multi-month claim window is insensitive to ~12s drift
        if (block.timestamp <= dist.claimDeadline) {
            revert ClaimWindowStillOpen(distributionId, dist.claimDeadline, block.timestamp);
        }

        sweptAmount = dist.totalAmount - dist.totalClaimed;
        dist.swept = true;

        if (sweptAmount > 0) {
            IERC20(dist.paymentToken).safeTransfer(treasury, sweptAmount);
        }

        emit UnclaimedYieldSwept(distributionId, treasury, dist.paymentToken, sweptAmount, msg.sender);
    }

    /// @notice Pauses distribution creation and yield claims during an emergency.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Resumes distribution operations after an emergency pause.
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /// @notice Returns the total number of distribution rounds funded so far.
    function distributionCount() external view returns (uint256 count) {
        return _distributionCount;
    }

    /// @notice Returns the full metadata and accounting state for a distribution round.
    /// @param distributionId 1-based distribution identifier.
    function getDistribution(uint256 distributionId) external view returns (Distribution memory dist) {
        if (distributionId == 0 || distributionId > _distributionCount) {
            revert InvalidDistributionId(distributionId);
        }
        return _distributions[distributionId];
    }

    /// @notice Returns the currently claimable payout for `account` in a given distribution round.
    /// @param distributionId 1-based distribution identifier.
    /// @param account Investor wallet address.
    /// @return payout Claimable payment token amount (`0` if already claimed, frozen, expired, or ineligible).
    function claimableAmount(uint256 distributionId, address account) external view returns (uint256 payout) {
        if (distributionId == 0 || distributionId > _distributionCount) return 0;

        Distribution storage dist = _distributions[distributionId];
        // forge-lint: disable-next-line(block-timestamp) -- multi-month claim window is insensitive to ~12s drift
        if (dist.swept || block.timestamp > dist.claimDeadline) return 0;
        if (hasClaimed[distributionId][account]) return 0;
        if (SECURITY_TOKEN.isFrozen(account)) return 0;

        uint256 holderBalance = SECURITY_TOKEN.balanceOfAt(account, dist.snapshotId);
        if (holderBalance == 0) return 0;

        return Math.mulDiv(dist.totalAmount, holderBalance, dist.snapshotSupply);
    }
}
