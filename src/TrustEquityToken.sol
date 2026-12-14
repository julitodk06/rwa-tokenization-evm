// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ITrustRegistry} from "./interfaces/ITrustRegistry.sol";

/// @title TrustEquityToken
/// @author Julio Antonio Villalobo
/// @notice Permissioned ERC-3643-inspired security token representing fractional beneficial
///         interests in an isolated Real-World Asset (RWA) fiduciary trust (fideicomiso).
/// @dev Key compliance and security invariants:
///      1. Supply Cap: `totalSupply()` can NEVER exceed the immutable `maxSupply` bound to the
///         trust's underlying net asset valuation.
///      2. On-Chain Compliance Gate (`_update`):
///         - Minting (`from == address(0)`): blocked when paused, cap exceeded, or recipient lacks
///           active KYC, minimum accreditation, allowed jurisdiction, or is frozen.
///         - Secondary transfers (`from != address(0) && to != address(0)`): blocked when paused,
///           or either sender or recipient is frozen or fails KYC/accreditation/jurisdiction checks.
///         - Redemptions / burning (`to == address(0)`): restricted to `ISSUER_ROLE`, blocked when
///           paused or when holder is frozen (enforcing separation of duties between compliance
///           and trustee issuance/liquidation).
///         - Forced compliance transfers (`forcedTransfer`): restricted to `COMPLIANCE_ROLE` for
///           court orders, probate, or wallet recovery; bypasses sender freeze/KYC only, while
///           strictly enforcing all recipient KYC, accreditation, jurisdiction, and freeze rules.
///      3. No unverified or frozen address can EVER receive tokens through any entrypoint.
contract TrustEquityToken is ERC20, AccessControl, Pausable {
    /// @notice Role authorized to mint trust participation tokens and burn upon redemption/liquidation.
    bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");

    /// @notice Role authorized to freeze/unfreeze accounts, restrict jurisdictions, and execute recovery transfers.
    bytes32 public constant COMPLIANCE_ROLE = keccak256("COMPLIANCE_ROLE");

    /// @notice Role authorized to trigger emergency circuit-breaker pauses.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    /// @notice Initialization parameters for an isolated fiduciary trust token.
    /// @param name ERC-20 token name (e.g., "Fideicomiso Torre Norte Series A").
    /// @param symbol ERC-20 ticker symbol (e.g., "FTN-A").
    /// @param trustId Unique canonical identifier of the legal trust vehicle.
    /// @param trustDocumentURI Off-chain URI / IPFS CID pointing to the executed trust deed.
    /// @param maxSupply Immutable maximum token supply backed by the trust's equity cap.
    /// @param identityRegistry Address of the `ITrustRegistry` KYC/accreditation contract.
    /// @param minAccreditation Minimum investor accreditation tier required for this trust.
    /// @param admin Address receiving `DEFAULT_ADMIN_ROLE`.
    /// @param issuer Address receiving `ISSUER_ROLE`.
    /// @param compliance Address receiving `COMPLIANCE_ROLE`.
    /// @param pauser Address receiving `PAUSER_ROLE`.
    struct TrustConfig {
        string name;
        string symbol;
        bytes32 trustId;
        string trustDocumentURI;
        uint256 maxSupply;
        address identityRegistry;
        ITrustRegistry.AccreditationLevel minAccreditation;
        address admin;
        address issuer;
        address compliance;
        address pauser;
    }

    /// @notice Unique canonical identifier of the legal trust vehicle.
    bytes32 public immutable TRUST_ID;

    /// @notice Immutable maximum supply cap bound to the fiduciary trust's equity valuation.
    uint256 public immutable MAX_SUPPLY;

    /// @notice Minimum accreditation tier required to hold tokens of this trust.
    ITrustRegistry.AccreditationLevel public immutable MIN_ACCREDITATION;

    /// @notice Active on-chain identity and KYC registry contract.
    ITrustRegistry public identityRegistry;

    /// @notice URI / content hash of the legal trust deed and regulatory prospectus.
    string public trustDocumentURI;

    /// @dev Accounts frozen by compliance (cannot send, receive, or redeem tokens).
    mapping(address account => bool frozen) private _frozen;

    /// @dev ISO-3166 numeric jurisdiction codes restricted from holding tokens in this trust.
    mapping(uint16 jurisdiction => bool blocked) private _blockedJurisdictions;

    /// @dev Scoped flag enabling `COMPLIANCE_ROLE` recovery transfers from frozen/expired senders
    ///      while keeping all recipient compliance checks strictly enforced.
    bool private _inForcedTransfer;

    /// @notice Emitted when tokens are minted to a verified investor during primary issuance.
    event TokensIssued(address indexed to, uint256 amount, address indexed issuer);

    /// @notice Emitted when tokens are burned during trust redemption or liquidation.
    event TokensRedeemed(address indexed from, uint256 amount, address indexed issuer);

    /// @notice Emitted when an account is frozen or unfrozen by compliance.
    event AccountFreezeUpdated(address indexed account, bool frozen, address indexed complianceOfficer);

    /// @notice Emitted when a jurisdiction restriction is enabled or removed for this trust.
    event JurisdictionRestrictionUpdated(uint16 indexed jurisdiction, bool blocked, address indexed complianceOfficer);

    /// @notice Emitted when compliance executes a regulated recovery or court-ordered transfer.
    event ForcedTransferExecuted(
        address indexed from, address indexed to, uint256 amount, address indexed complianceOfficer, string reason
    );

    /// @notice Emitted when the identity registry contract reference is updated by admin.
    event IdentityRegistryUpdated(
        address indexed previousRegistry, address indexed newRegistry, address indexed updatedBy
    );

    /// @notice Emitted when the legal trust deed URI is updated by admin.
    event TrustDocumentURIUpdated(string previousURI, string newURI, address indexed updatedBy);

    /// @notice Reverted when a required address parameter is `address(0)`.
    error ZeroAddress();

    /// @notice Reverted when an amount or cap parameter is zero.
    error ZeroAmount();

    /// @notice Reverted when the trust identifier is empty.
    error InvalidTrustId();

    /// @notice Reverted when minimum accreditation is set to `NONE`.
    error InvalidMinAccreditation();

    /// @notice Reverted when minting would cause `totalSupply()` to exceed `MAX_SUPPLY`.
    error CapExceeded(uint256 currentSupply, uint256 requestedAmount, uint256 maxSupply);

    /// @notice Reverted when an account involved in a token movement is frozen.
    error AccountFrozen(address account);

    /// @notice Reverted when an account lacks active, unexpired KYC verification.
    error InvestorNotVerified(address account);

    /// @notice Reverted when an investor's accreditation tier is below `MIN_ACCREDITATION`.
    error InsufficientAccreditation(
        address account, ITrustRegistry.AccreditationLevel current, ITrustRegistry.AccreditationLevel required
    );

    /// @notice Reverted when an investor belongs to a jurisdiction blocked for this trust.
    error JurisdictionBlocked(address account, uint16 jurisdiction);

    /// @notice Reverted when attempting to freeze an already frozen account or unfreeze an active one.
    error FreezeStateUnchanged(address account, bool currentState);

    /// @notice Reverted when an address supplied as registry contains no contract bytecode.
    error RegistryNotContract(address registry);

    /// @notice Reverted when attempting to set the identity registry to its current address.
    error RegistryUnchanged(address registry);

    /// @notice Reverted when an ISO-3166 numeric jurisdiction code is zero.
    error InvalidJurisdiction();

    /// @notice Reverted when attempting to apply an unchanged jurisdiction restriction state.
    error JurisdictionStateUnchanged(uint16 jurisdiction, bool currentState);

    /// @notice Deploys an isolated permissioned security token for a fiduciary trust.
    /// @param config Structured trust configuration and role assignments.
    constructor(TrustConfig memory config) ERC20(config.name, config.symbol) {
        if (config.trustId == bytes32(0)) revert InvalidTrustId();
        if (config.maxSupply == 0) revert ZeroAmount();
        if (config.minAccreditation == ITrustRegistry.AccreditationLevel.NONE) {
            revert InvalidMinAccreditation();
        }
        if (
            config.identityRegistry == address(0) || config.admin == address(0) || config.issuer == address(0)
                || config.compliance == address(0) || config.pauser == address(0)
        ) {
            revert ZeroAddress();
        }
        if (config.identityRegistry.code.length == 0) {
            revert RegistryNotContract(config.identityRegistry);
        }

        TRUST_ID = config.trustId;
        MAX_SUPPLY = config.maxSupply;
        MIN_ACCREDITATION = config.minAccreditation;
        identityRegistry = ITrustRegistry(config.identityRegistry);
        trustDocumentURI = config.trustDocumentURI;

        _grantRole(DEFAULT_ADMIN_ROLE, config.admin);
        _grantRole(ISSUER_ROLE, config.issuer);
        _grantRole(COMPLIANCE_ROLE, config.compliance);
        _grantRole(PAUSER_ROLE, config.pauser);
    }

    /// @notice Mints participation tokens to a verified, non-frozen investor within `MAX_SUPPLY`.
    /// @param to Verified investor receiving newly issued tokens.
    /// @param amount Number of token units (18 decimals) to mint.
    function mint(address to, uint256 amount) external onlyRole(ISSUER_ROLE) {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        _mint(to, amount);
        emit TokensIssued(to, amount, msg.sender);
    }

    /// @notice Burns participation tokens from an investor during redemption or trust liquidation.
    /// @dev Blocked if the contract is paused or the holder account is frozen.
    /// @param from Investor address whose tokens are being redeemed.
    /// @param amount Number of token units to burn.
    function burn(address from, uint256 amount) external onlyRole(ISSUER_ROLE) {
        if (from == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        _burn(from, amount);
        emit TokensRedeemed(from, amount, msg.sender);
    }

    /// @notice Freezes an account, preventing it from sending, receiving, or redeeming tokens.
    /// @param account Wallet address to freeze.
    function freezeAccount(address account) external onlyRole(COMPLIANCE_ROLE) {
        if (account == address(0)) revert ZeroAddress();
        if (_frozen[account]) revert FreezeStateUnchanged(account, true);

        _frozen[account] = true;
        emit AccountFreezeUpdated(account, true, msg.sender);
    }

    /// @notice Unfreezes a previously frozen account.
    /// @param account Wallet address to unfreeze.
    function unfreezeAccount(address account) external onlyRole(COMPLIANCE_ROLE) {
        if (account == address(0)) revert ZeroAddress();
        if (!_frozen[account]) revert FreezeStateUnchanged(account, false);

        _frozen[account] = false;
        emit AccountFreezeUpdated(account, false, msg.sender);
    }

    /// @notice Blocks or unblocks an ISO-3166 numeric jurisdiction code for this trust.
    /// @param jurisdiction ISO-3166-1 numeric jurisdiction code (non-zero).
    /// @param blocked True to block the jurisdiction, false to allow it.
    function setJurisdictionBlocked(uint16 jurisdiction, bool blocked) external onlyRole(COMPLIANCE_ROLE) {
        if (jurisdiction == 0) revert InvalidJurisdiction();
        if (_blockedJurisdictions[jurisdiction] == blocked) {
            revert JurisdictionStateUnchanged(jurisdiction, blocked);
        }

        _blockedJurisdictions[jurisdiction] = blocked;
        emit JurisdictionRestrictionUpdated(jurisdiction, blocked, msg.sender);
    }

    /// @notice Executes a compliance-authorized forced transfer (e.g., court order, probate, wallet recovery).
    /// @dev Bypasses freeze and KYC checks on `from` ONLY; `to` MUST still pass all freeze, KYC,
    ///      accreditation, and jurisdiction checks. Contract must not be paused.
    /// @param from Source holder address.
    /// @param to Verified, non-frozen destination investor address.
    /// @param amount Number of token units to transfer.
    /// @param reason Compliance or legal reference logged in the audit event.
    function forcedTransfer(address from, address to, uint256 amount, string calldata reason)
        external
        onlyRole(COMPLIANCE_ROLE)
    {
        if (from == address(0) || to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        _inForcedTransfer = true;
        _transfer(from, to, amount);
        _inForcedTransfer = false;

        emit ForcedTransferExecuted(from, to, amount, msg.sender, reason);
    }

    /// @notice Pauses all token mints, transfers, and redemptions in an emergency.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Resumes token operations after an emergency pause.
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /// @notice Updates the identity registry contract referenced by this trust token.
    /// @param newRegistry Address of the new deployed `ITrustRegistry` contract.
    function setIdentityRegistry(address newRegistry) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newRegistry == address(0)) revert ZeroAddress();
        if (newRegistry.code.length == 0) revert RegistryNotContract(newRegistry);

        address previous = address(identityRegistry);
        if (newRegistry == previous) revert RegistryUnchanged(newRegistry);

        identityRegistry = ITrustRegistry(newRegistry);
        emit IdentityRegistryUpdated(previous, newRegistry, msg.sender);
    }

    /// @notice Updates the legal trust deed / prospectus URI (e.g., trust addendum).
    /// @param newURI Updated document URI or IPFS CID.
    function setTrustDocumentURI(string calldata newURI) external onlyRole(DEFAULT_ADMIN_ROLE) {
        string memory previous = trustDocumentURI;
        trustDocumentURI = newURI;
        emit TrustDocumentURIUpdated(previous, newURI, msg.sender);
    }

    /// @notice Returns whether an account is currently frozen.
    /// @param account Wallet address to query.
    /// @return frozen True if the account is frozen.
    function isFrozen(address account) external view returns (bool frozen) {
        return _frozen[account];
    }

    /// @notice Returns whether a jurisdiction code is currently blocked for this trust.
    /// @param jurisdiction ISO-3166-1 numeric jurisdiction code.
    /// @return blocked True if blocked.
    function isJurisdictionBlocked(uint16 jurisdiction) external view returns (bool blocked) {
        return _blockedJurisdictions[jurisdiction];
    }

    /// @notice Returns the remaining mintable token capacity before reaching `MAX_SUPPLY`.
    /// @return remaining Available supply headroom (`MAX_SUPPLY - totalSupply()`).
    function remainingSupplyCap() external view returns (uint256 remaining) {
        return MAX_SUPPLY - totalSupply();
    }

    /// @notice Returns true if `account` currently satisfies all compliance requirements to receive tokens.
    /// @param account Wallet address to evaluate.
    /// @return eligible True if not frozen, KYC is active/unexpired, accredited, and jurisdiction allowed.
    function canHoldTokens(address account) external view returns (bool eligible) {
        if (account == address(0) || _frozen[account]) return false;

        ITrustRegistry.InvestorIdentity memory id = identityRegistry.getIdentity(account);
        // forge-lint: disable-next-line(block-timestamp) -- multi-month KYC expiry is insensitive to ~12s validator drift
        if (!id.isVerified || id.expiresAt <= block.timestamp) return false;
        if (uint8(id.accreditation) < uint8(MIN_ACCREDITATION)) return false;
        if (_blockedJurisdictions[id.jurisdiction]) return false;

        return true;
    }

    /// @dev Central OpenZeppelin v5 ERC-20 hook enforcing pause, supply cap, freeze, and KYC rules
    ///      across every mint, transfer, and burn path (Checks-Effects-Interactions).
    function _update(address from, address to, uint256 value) internal override whenNotPaused {
        // 1. Minting path: enforce immutable fiduciary supply cap without overflow risk.
        if (from == address(0)) {
            uint256 currentSupply = totalSupply();
            if (value > MAX_SUPPLY - currentSupply) {
                revert CapExceeded(currentSupply, value, MAX_SUPPLY);
            }
        }

        // 2. Sender checks (skipped on mint and during compliance-authorized forcedTransfer).
        if (from != address(0) && !_inForcedTransfer) {
            if (_frozen[from]) revert AccountFrozen(from);
            // Enforce sender KYC on secondary transfers; allow ISSUER_ROLE redemptions (burn)
            // from non-frozen holders even if their KYC expired prior to trust liquidation.
            if (to != address(0)) {
                _enforceCompliance(from);
            }
        }

        // 3. Recipient checks (enforced unconditionally on every mint, transfer, and forcedTransfer).
        if (to != address(0)) {
            if (_frozen[to]) revert AccountFrozen(to);
            _enforceCompliance(to);
        }

        // 4. Effects: execute balance and supply state transitions.
        super._update(from, to, value);
    }

    /// @dev Validates active KYC, minimum accreditation tier, and allowed jurisdiction against `identityRegistry`.
    function _enforceCompliance(address account) internal view {
        ITrustRegistry.InvestorIdentity memory id = identityRegistry.getIdentity(account);

        // forge-lint: disable-next-line(block-timestamp) -- multi-month KYC expiry is insensitive to ~12s validator drift
        if (!id.isVerified || id.expiresAt <= block.timestamp) {
            revert InvestorNotVerified(account);
        }
        if (uint8(id.accreditation) < uint8(MIN_ACCREDITATION)) {
            revert InsufficientAccreditation(account, id.accreditation, MIN_ACCREDITATION);
        }
        if (_blockedJurisdictions[id.jurisdiction]) {
            revert JurisdictionBlocked(account, id.jurisdiction);
        }
    }
}
