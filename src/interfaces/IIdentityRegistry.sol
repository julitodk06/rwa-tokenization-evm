// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IIdentityRegistry
/// @author Julio Antonio Villalobo
/// @notice On-chain investor identity, jurisdiction, and accreditation registry interface
///         for permissioned Real-World Asset (RWA) security tokens.
/// @dev Stores only compliance status metadata and an off-chain dossier commitment hash;
///      no Personally Identifiable Information (PII) is ever written on-chain.
interface IIdentityRegistry {
    /// @notice Investor accreditation tiers aligned with institutional RWA offerings.
    enum AccreditationLevel {
        NONE,
        RETAIL,
        ACCREDITED,
        INSTITUTIONAL,
        QUALIFIED_PURCHASER
    }

    /// @notice On-chain compliance record for a registered investor wallet.
    /// @param isVerified Whether the investor currently holds an active KYC approval.
    /// @param jurisdiction ISO-3166-1 numeric country code (e.g., 32 = AR, 840 = US, 724 = ES).
    /// @param accreditation Approved investor accreditation tier.
    /// @param expiresAt UNIX timestamp (seconds) after which KYC approval is no longer valid.
    /// @param identityHash Cryptographic commitment (e.g., keccak256) to the off-chain KYC/AML dossier.
    struct InvestorIdentity {
        bool isVerified;
        uint16 jurisdiction;
        AccreditationLevel accreditation;
        uint64 expiresAt;
        bytes32 identityHash;
    }

    /// @notice Emitted when an investor is registered or updated in the KYC registry.
    event InvestorRegistered(
        address indexed investor,
        uint16 indexed jurisdiction,
        address indexed registrar,
        AccreditationLevel accreditation,
        uint64 expiresAt,
        bytes32 identityHash
    );

    /// @notice Emitted when an existing investor's KYC expiration is renewed.
    event InvestorKycRenewed(
        address indexed investor,
        address indexed registrar,
        uint64 previousExpiresAt,
        uint64 newExpiresAt,
        bytes32 newIdentityHash
    );

    /// @notice Emitted when an investor's KYC verification is revoked.
    event InvestorRevoked(address indexed investor, address indexed revokedBy, string reason);

    /// @notice Reverted when a zero address is supplied.
    error ZeroAddress();

    /// @notice Reverted when an ISO-3166 numeric jurisdiction code is zero.
    error InvalidJurisdiction();

    /// @notice Reverted when `AccreditationLevel.NONE` is supplied during registration.
    error InvalidAccreditationLevel();

    /// @notice Reverted when a KYC expiration timestamp is not strictly in the future.
    error InvalidExpiration(uint64 providedExpiresAt, uint256 currentTimestamp);

    /// @notice Reverted when an off-chain identity commitment hash is empty.
    error InvalidIdentityHash();

    /// @notice Reverted when trying to renew or revoke an investor without an active registration.
    error InvestorNotRegistered(address investor);

    /// @notice Reverted when batch registration arrays do not share the same length or are empty.
    error ArrayLengthMismatch();

    /// @notice Registers or updates a verified investor's KYC record.
    /// @param investor Wallet address of the verified investor.
    /// @param jurisdiction ISO-3166-1 numeric jurisdiction code.
    /// @param accreditation Investor accreditation tier.
    /// @param expiresAt UNIX timestamp when KYC approval expires.
    /// @param identityHash Commitment hash of the off-chain KYC/AML verification dossier.
    function registerInvestor(
        address investor,
        uint16 jurisdiction,
        AccreditationLevel accreditation,
        uint64 expiresAt,
        bytes32 identityHash
    ) external;

    /// @notice Renews KYC expiration and dossier hash for an already registered investor.
    /// @param investor Wallet address of the investor.
    /// @param newExpiresAt New future UNIX expiration timestamp.
    /// @param newIdentityHash Updated off-chain KYC dossier commitment hash.
    function renewKyc(address investor, uint64 newExpiresAt, bytes32 newIdentityHash) external;

    /// @notice Revokes an investor's KYC verification immediately.
    /// @param investor Wallet address to revoke.
    /// @param reason Compliance reason recorded in the audit event.
    function revokeInvestor(address investor, string calldata reason) external;

    /// @notice Returns true if the investor is verified and their KYC has not expired.
    /// @param investor Wallet address to check.
    /// @return verified True when KYC is active and unexpired.
    function isVerified(address investor) external view returns (bool verified);

    /// @notice Returns true if the investor has active KYC and meets the minimum accreditation tier.
    /// @param investor Wallet address to check.
    /// @param minLevel Minimum required accreditation tier.
    /// @return eligible True when KYC is active, unexpired, and `accreditation >= minLevel`.
    function isVerifiedWithMinimumTier(address investor, AccreditationLevel minLevel)
        external
        view
        returns (bool eligible);

    /// @notice Returns the stored identity record for an investor address.
    /// @param investor Wallet address to query.
    /// @return identity Full `InvestorIdentity` struct.
    function getIdentity(address investor) external view returns (InvestorIdentity memory identity);
}
