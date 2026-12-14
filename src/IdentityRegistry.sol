// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {IIdentityRegistry} from "./interfaces/IIdentityRegistry.sol";

/// @title IdentityRegistry
/// @author Julio Antonio Villalobo
/// @notice Institutional on-chain KYC/AML whitelist and accreditation registry shared across
///         multiple isolated Real-World Asset (RWA) security token offerings.
/// @dev Follows ERC-3643 identity-registry principles with role-based access control:
///      - `DEFAULT_ADMIN_ROLE`: manages compliance registrar assignments.
///      - `REGISTRAR_ROLE`: registers, renews, and revokes investor KYC status.
///      Zero PII is stored on-chain; only compliance flags, ISO-3166 numeric jurisdiction,
///      accreditation tier, expiration timestamp, and a cryptographic dossier commitment hash.
contract IdentityRegistry is AccessControl, IIdentityRegistry {
    /// @notice Role authorized to onboard, renew, and revoke verified investors.
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");

    /// @dev Mapping of investor wallet address to their on-chain compliance record.
    mapping(address investor => InvestorIdentity identity) private _identities;

    /// @notice Deploys the registry and assigns initial admin and registrar roles.
    /// @param admin Address granted `DEFAULT_ADMIN_ROLE`.
    /// @param registrar Address granted `REGISTRAR_ROLE`.
    constructor(address admin, address registrar) {
        if (admin == address(0) || registrar == address(0)) {
            revert ZeroAddress();
        }

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(REGISTRAR_ROLE, registrar);
    }

    /// @inheritdoc IIdentityRegistry
    function registerInvestor(
        address investor,
        uint16 jurisdiction,
        AccreditationLevel accreditation,
        uint64 expiresAt,
        bytes32 identityHash
    ) external onlyRole(REGISTRAR_ROLE) {
        _registerInvestor(investor, jurisdiction, accreditation, expiresAt, identityHash);
    }

    /// @notice Batch-registers multiple verified investors in a single transaction.
    /// @dev Enforces equal non-zero array lengths and applies identical validation per entry.
    /// @param investors Array of investor wallet addresses.
    /// @param jurisdictions Array of ISO-3166-1 numeric country codes.
    /// @param accreditations Array of accreditation tiers.
    /// @param expirations Array of UNIX KYC expiration timestamps.
    /// @param identityHashes Array of off-chain KYC dossier commitment hashes.
    function batchRegisterInvestors(
        address[] calldata investors,
        uint16[] calldata jurisdictions,
        AccreditationLevel[] calldata accreditations,
        uint64[] calldata expirations,
        bytes32[] calldata identityHashes
    ) external onlyRole(REGISTRAR_ROLE) {
        uint256 len = investors.length;
        if (
            len == 0 || len != jurisdictions.length || len != accreditations.length || len != expirations.length
                || len != identityHashes.length
        ) {
            revert ArrayLengthMismatch();
        }

        for (uint256 i = 0; i < len; ++i) {
            _registerInvestor(investors[i], jurisdictions[i], accreditations[i], expirations[i], identityHashes[i]);
        }
    }

    /// @inheritdoc IIdentityRegistry
    function renewKyc(address investor, uint64 newExpiresAt, bytes32 newIdentityHash)
        external
        onlyRole(REGISTRAR_ROLE)
    {
        if (investor == address(0)) revert ZeroAddress();
        // forge-lint: disable-next-line(block-timestamp) -- multi-month KYC expiry is insensitive to ~12s validator drift
        if (newExpiresAt <= block.timestamp) revert InvalidExpiration(newExpiresAt, block.timestamp);
        if (newIdentityHash == bytes32(0)) revert InvalidIdentityHash();

        InvestorIdentity storage record = _identities[investor];
        if (!record.isVerified) revert InvestorNotRegistered(investor);

        uint64 previousExpiresAt = record.expiresAt;
        record.expiresAt = newExpiresAt;
        record.identityHash = newIdentityHash;

        emit InvestorKycRenewed(investor, msg.sender, previousExpiresAt, newExpiresAt, newIdentityHash);
    }

    /// @inheritdoc IIdentityRegistry
    function revokeInvestor(address investor, string calldata reason) external onlyRole(REGISTRAR_ROLE) {
        if (investor == address(0)) revert ZeroAddress();

        InvestorIdentity storage record = _identities[investor];
        if (!record.isVerified) revert InvestorNotRegistered(investor);

        record.isVerified = false;
        record.expiresAt = 0;

        emit InvestorRevoked(investor, msg.sender, reason);
    }

    /// @inheritdoc IIdentityRegistry
    function isVerified(address investor) external view returns (bool verified) {
        InvestorIdentity storage record = _identities[investor];
        // forge-lint: disable-next-line(block-timestamp) -- multi-month KYC expiry is insensitive to ~12s validator drift
        return record.isVerified && record.expiresAt > block.timestamp;
    }

    /// @inheritdoc IIdentityRegistry
    function isVerifiedWithMinimumTier(address investor, AccreditationLevel minLevel)
        external
        view
        returns (bool eligible)
    {
        InvestorIdentity storage record = _identities[investor];
        // forge-lint: disable-next-line(block-timestamp) -- multi-month KYC expiry is insensitive to ~12s validator drift
        return record.isVerified && record.expiresAt > block.timestamp && uint8(record.accreditation) >= uint8(minLevel);
    }

    /// @inheritdoc IIdentityRegistry
    function getIdentity(address investor) external view returns (InvestorIdentity memory identity) {
        return _identities[investor];
    }

    /// @dev Validates and persists a single investor compliance record (Checks-Effects).
    function _registerInvestor(
        address investor,
        uint16 jurisdiction,
        AccreditationLevel accreditation,
        uint64 expiresAt,
        bytes32 identityHash
    ) internal {
        // Atomic all-or-nothing validation is intentional for compliance batch onboarding.
        // forge-lint: disable-next-line(require-revert-in-loop)
        if (investor == address(0)) revert ZeroAddress();
        // forge-lint: disable-next-line(require-revert-in-loop)
        if (jurisdiction == 0) revert InvalidJurisdiction();
        // forge-lint: disable-next-line(require-revert-in-loop)
        if (accreditation == AccreditationLevel.NONE) revert InvalidAccreditationLevel();
        // forge-lint: disable-next-line(require-revert-in-loop,block-timestamp)
        if (expiresAt <= block.timestamp) revert InvalidExpiration(expiresAt, block.timestamp);
        // forge-lint: disable-next-line(require-revert-in-loop)
        if (identityHash == bytes32(0)) revert InvalidIdentityHash();

        _identities[investor] = InvestorIdentity({
            isVerified: true,
            jurisdiction: jurisdiction,
            accreditation: accreditation,
            expiresAt: expiresAt,
            identityHash: identityHash
        });

        emit InvestorRegistered(investor, jurisdiction, msg.sender, accreditation, expiresAt, identityHash);
    }
}
