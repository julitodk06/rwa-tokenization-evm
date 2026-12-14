// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ITrustRegistry} from "./interfaces/ITrustRegistry.sol";
import {TrustEquityToken} from "./TrustEquityToken.sol";

/// @title TrustFactory
/// @author Julio Antonio Villalobo
/// @notice Factory contract that deploys isolated `TrustEquityToken` instances—one per legal
///         fiduciary trust (fideicomiso)—sharing a canonical on-chain `ITrustRegistry`.
/// @dev Enforces strict patrimonial isolation between real-world asset offerings so that
///      caps, freeze lists, jurisdiction rules, emergency pauses, and trustee roles never
///      bleed across independent legal vehicles, while emitting structured events for
///      off-chain backend indexers.
contract TrustFactory is AccessControl, ReentrancyGuard {
    /// @notice Role authorized to deploy new isolated fiduciary trust token instances.
    bytes32 public constant DEPLOYER_ROLE = keccak256("DEPLOYER_ROLE");

    /// @notice Parameters required to deploy a new isolated fiduciary trust token.
    /// @param name ERC-20 token name.
    /// @param symbol ERC-20 ticker symbol.
    /// @param trustId Unique canonical identifier of the legal trust vehicle.
    /// @param trustDocumentURI Off-chain URI / IPFS CID of the legal trust deed.
    /// @param maxSupply Maximum token supply bound to the trust's net equity.
    /// @param minAccreditation Minimum investor accreditation tier required for this trust.
    /// @param admin Address granted `DEFAULT_ADMIN_ROLE` on the deployed token.
    /// @param issuer Address granted `ISSUER_ROLE` on the deployed token.
    /// @param compliance Address granted `COMPLIANCE_ROLE` on the deployed token.
    /// @param pauser Address granted `PAUSER_ROLE` on the deployed token.
    struct CreateTrustParams {
        string name;
        string symbol;
        bytes32 trustId;
        string trustDocumentURI;
        uint256 maxSupply;
        ITrustRegistry.AccreditationLevel minAccreditation;
        address admin;
        address issuer;
        address compliance;
        address pauser;
    }

    /// @notice Canonical identity registry injected into newly deployed trust tokens.
    ITrustRegistry public identityRegistry;

    /// @notice Mapping from unique legal trust identifier to its deployed `TrustEquityToken` address.
    mapping(bytes32 trustId => address token) public trustById;

    /// @notice Registry flag identifying tokens legitimately deployed through this factory.
    mapping(address token => bool registered) public isRegisteredTrust;

    /// @dev Append-only list of all deployed trust token addresses for enumeration.
    address[] private _allTrusts;

    /// @notice Emitted whenever a new isolated fiduciary trust token is deployed.
    /// @dev Indexed fields (`trustId`, `tokenAddress`, `admin`) support efficient backend indexing.
    event TrustDeployed(
        bytes32 indexed trustId,
        address indexed tokenAddress,
        address indexed admin,
        string name,
        string symbol,
        uint256 maxSupply,
        ITrustRegistry.AccreditationLevel minAccreditation,
        string trustDocumentURI
    );

    /// @notice Emitted when the factory's default identity registry is updated for future deployments.
    event DefaultRegistryUpdated(
        address indexed previousRegistry, address indexed newRegistry, address indexed updatedBy
    );

    /// @notice Reverted when a required address parameter is `address(0)`.
    error ZeroAddress();

    /// @notice Reverted when the registry address contains no contract bytecode.
    error RegistryNotContract(address registry);

    /// @notice Reverted when attempting to set the default registry to its current address.
    error RegistryUnchanged(address registry);

    /// @notice Reverted when `trustId` is empty (`bytes32(0)`).
    error InvalidTrustId();

    /// @notice Reverted when a trust with the same `trustId` has already been deployed.
    error TrustAlreadyExists(bytes32 trustId, address existingToken);

    /// @notice Reverted when token name or symbol is empty.
    error EmptyTokenMetadata();

    /// @notice Reverted when an index passed to `getTrustAt` is out of bounds.
    error IndexOutOfBounds(uint256 index, uint256 length);

    /// @notice Deploys the factory linked to an existing `ITrustRegistry`.
    /// @param identityRegistry_ Address of the deployed `TrustRegistry` contract.
    /// @param admin Address granted `DEFAULT_ADMIN_ROLE`.
    /// @param deployer Address granted `DEPLOYER_ROLE`.
    constructor(address identityRegistry_, address admin, address deployer) {
        if (identityRegistry_ == address(0) || admin == address(0) || deployer == address(0)) {
            revert ZeroAddress();
        }
        if (identityRegistry_.code.length == 0) {
            revert RegistryNotContract(identityRegistry_);
        }

        identityRegistry = ITrustRegistry(identityRegistry_);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(DEPLOYER_ROLE, deployer);
    }

    /// @notice Deploys an isolated `TrustEquityToken` for a new fiduciary trust.
    /// @dev Follows Checks-Effects-Interactions: validates uniqueness and metadata, deploys
    ///      the isolated trust token with trusted bytecode, records it in factory state, and
    ///      emits an indexable `TrustDeployed` event.
    /// @param params Structured parameters defining the trust token and governance roles.
    /// @return tokenAddress Address of the newly deployed `TrustEquityToken`.
    // forge-lint: disable-next-item(reentrancy-events)
    function createTrust(CreateTrustParams calldata params)
        external
        nonReentrant
        onlyRole(DEPLOYER_ROLE)
        returns (address tokenAddress)
    {
        if (params.trustId == bytes32(0)) revert InvalidTrustId();
        if (trustById[params.trustId] != address(0)) {
            revert TrustAlreadyExists(params.trustId, trustById[params.trustId]);
        }
        if (bytes(params.name).length == 0 || bytes(params.symbol).length == 0) {
            revert EmptyTokenMetadata();
        }

        TrustEquityToken.TrustConfig memory config = TrustEquityToken.TrustConfig({
            name: params.name,
            symbol: params.symbol,
            trustId: params.trustId,
            trustDocumentURI: params.trustDocumentURI,
            maxSupply: params.maxSupply,
            identityRegistry: address(identityRegistry),
            minAccreditation: params.minAccreditation,
            admin: params.admin,
            issuer: params.issuer,
            compliance: params.compliance,
            pauser: params.pauser
        });

        TrustEquityToken token = new TrustEquityToken(config);
        tokenAddress = address(token);

        trustById[params.trustId] = tokenAddress;
        isRegisteredTrust[tokenAddress] = true;
        _allTrusts.push(tokenAddress);

        // TrustEquityToken is trusted local bytecode with zero external callbacks in constructor.
        emit TrustDeployed(
            params.trustId,
            tokenAddress,
            params.admin,
            params.name,
            params.symbol,
            params.maxSupply,
            params.minAccreditation,
            params.trustDocumentURI
        );
    }

    /// @notice Updates the canonical `ITrustRegistry` used for future trust deployments.
    /// @dev Does not mutate already-deployed trusts, preserving trust-level governance autonomy.
    /// @param newRegistry Address of the new deployed `ITrustRegistry` contract.
    function setIdentityRegistry(address newRegistry) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newRegistry == address(0)) revert ZeroAddress();
        if (newRegistry.code.length == 0) revert RegistryNotContract(newRegistry);

        address previous = address(identityRegistry);
        if (newRegistry == previous) revert RegistryUnchanged(newRegistry);

        identityRegistry = ITrustRegistry(newRegistry);
        emit DefaultRegistryUpdated(previous, newRegistry, msg.sender);
    }

    /// @notice Returns the total number of fiduciary trusts deployed by this factory.
    /// @return count Total count of deployed trust tokens.
    function getTrustCount() external view returns (uint256 count) {
        return _allTrusts.length;
    }

    /// @notice Returns the deployed trust token address at a given index.
    /// @param index Zero-based index into the list of deployed trusts.
    /// @return tokenAddress Address of the `TrustEquityToken` at `index`.
    function getTrustAt(uint256 index) external view returns (address tokenAddress) {
        uint256 len = _allTrusts.length;
        if (index >= len) revert IndexOutOfBounds(index, len);
        return _allTrusts[index];
    }

    /// @notice Returns all trust token addresses deployed by this factory.
    /// @return trusts Array of deployed `TrustEquityToken` addresses.
    function getAllTrusts() external view returns (address[] memory trusts) {
        return _allTrusts;
    }
}
