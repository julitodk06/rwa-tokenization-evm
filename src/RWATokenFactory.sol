// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IIdentityRegistry} from "./interfaces/IIdentityRegistry.sol";
import {RWASecurityToken} from "./RWASecurityToken.sol";

/// @title RWATokenFactory
/// @author Julio Antonio Villalobo
/// @notice Factory contract that deploys isolated `RWASecurityToken` instances—one per legal
///         RWA vehicle (e.g., SPV or fiduciary structure)—sharing a canonical on-chain `IIdentityRegistry`.
/// @dev Enforces strict patrimonial isolation between real-world asset offerings so that
///      caps, freeze lists, jurisdiction rules, emergency pauses, and issuer roles never
///      bleed across independent legal vehicles, while emitting structured events for
///      off-chain backend indexers.
contract RWATokenFactory is AccessControl, ReentrancyGuard {
    /// @notice Role authorized to deploy new isolated RWA security token instances.
    bytes32 public constant DEPLOYER_ROLE = keccak256("DEPLOYER_ROLE");

    /// @notice Parameters required to deploy a new isolated RWA security token offering.
    /// @param name ERC-20 token name.
    /// @param symbol ERC-20 ticker symbol.
    /// @param assetId Unique canonical identifier of the legal vehicle / offering.
    /// @param offeringDocumentURI Off-chain URI / IPFS CID of the legal deed or prospectus.
    /// @param maxSupply Maximum token supply bound to the offering's net equity.
    /// @param minAccreditation Minimum investor accreditation tier required for this offering.
    /// @param admin Address granted `DEFAULT_ADMIN_ROLE` on the deployed token.
    /// @param issuer Address granted `ISSUER_ROLE` on the deployed token.
    /// @param compliance Address granted `COMPLIANCE_ROLE` on the deployed token.
    /// @param pauser Address granted `PAUSER_ROLE` on the deployed token.
    struct CreateOfferingParams {
        string name;
        string symbol;
        bytes32 assetId;
        string offeringDocumentURI;
        uint256 maxSupply;
        IIdentityRegistry.AccreditationLevel minAccreditation;
        address admin;
        address issuer;
        address compliance;
        address pauser;
    }

    /// @notice Canonical identity registry injected into newly deployed security tokens.
    IIdentityRegistry public identityRegistry;

    /// @notice Mapping from unique legal asset identifier to its deployed `RWASecurityToken` address.
    mapping(bytes32 assetId => address token) public tokenByAssetId;

    /// @notice Registry flag identifying tokens legitimately deployed through this factory.
    mapping(address token => bool registered) public isRegisteredToken;

    /// @dev Append-only list of all deployed security token addresses for enumeration.
    address[] private _allTokens;

    /// @notice Emitted whenever a new isolated RWA security token offering is deployed.
    /// @dev Indexed fields (`assetId`, `tokenAddress`, `admin`) support efficient backend indexing.
    event OfferingDeployed(
        bytes32 indexed assetId,
        address indexed tokenAddress,
        address indexed admin,
        string name,
        string symbol,
        uint256 maxSupply,
        IIdentityRegistry.AccreditationLevel minAccreditation,
        string offeringDocumentURI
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

    /// @notice Reverted when `assetId` is empty (`bytes32(0)`).
    error InvalidAssetId();

    /// @notice Reverted when an offering with the same `assetId` has already been deployed.
    error OfferingAlreadyExists(bytes32 assetId, address existingToken);

    /// @notice Reverted when token name or symbol is empty.
    error EmptyTokenMetadata();

    /// @notice Reverted when an index passed to `getOfferingAt` is out of bounds.
    error IndexOutOfBounds(uint256 index, uint256 length);

    /// @notice Deploys the factory linked to an existing `IIdentityRegistry`.
    /// @param identityRegistry_ Address of the deployed `IdentityRegistry` contract.
    /// @param admin Address granted `DEFAULT_ADMIN_ROLE`.
    /// @param deployer Address granted `DEPLOYER_ROLE`.
    constructor(address identityRegistry_, address admin, address deployer) {
        if (identityRegistry_ == address(0) || admin == address(0) || deployer == address(0)) {
            revert ZeroAddress();
        }
        if (identityRegistry_.code.length == 0) {
            revert RegistryNotContract(identityRegistry_);
        }

        identityRegistry = IIdentityRegistry(identityRegistry_);
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(DEPLOYER_ROLE, deployer);
    }

    /// @notice Deploys an isolated `RWASecurityToken` for a new RWA offering.
    /// @dev Follows Checks-Effects-Interactions: validates uniqueness and metadata, deploys
    ///      the isolated security token with trusted bytecode, records it in factory state, and
    ///      emits an indexable `OfferingDeployed` event.
    /// @param params Structured parameters defining the offering token and governance roles.
    /// @return tokenAddress Address of the newly deployed `RWASecurityToken`.
    // forge-lint: disable-next-item(reentrancy-events)
    function createOffering(CreateOfferingParams calldata params)
        external
        nonReentrant
        onlyRole(DEPLOYER_ROLE)
        returns (address tokenAddress)
    {
        if (params.assetId == bytes32(0)) revert InvalidAssetId();
        if (tokenByAssetId[params.assetId] != address(0)) {
            revert OfferingAlreadyExists(params.assetId, tokenByAssetId[params.assetId]);
        }
        if (bytes(params.name).length == 0 || bytes(params.symbol).length == 0) {
            revert EmptyTokenMetadata();
        }

        RWASecurityToken.TokenConfig memory config = RWASecurityToken.TokenConfig({
            name: params.name,
            symbol: params.symbol,
            assetId: params.assetId,
            offeringDocumentURI: params.offeringDocumentURI,
            maxSupply: params.maxSupply,
            identityRegistry: address(identityRegistry),
            minAccreditation: params.minAccreditation,
            admin: params.admin,
            issuer: params.issuer,
            compliance: params.compliance,
            pauser: params.pauser
        });

        RWASecurityToken token = new RWASecurityToken(config);
        tokenAddress = address(token);

        tokenByAssetId[params.assetId] = tokenAddress;
        isRegisteredToken[tokenAddress] = true;
        _allTokens.push(tokenAddress);

        // RWASecurityToken is trusted local bytecode with zero external callbacks in constructor.
        emit OfferingDeployed(
            params.assetId,
            tokenAddress,
            params.admin,
            params.name,
            params.symbol,
            params.maxSupply,
            params.minAccreditation,
            params.offeringDocumentURI
        );
    }

    /// @notice Updates the canonical `IIdentityRegistry` used for future offering deployments.
    /// @dev Does not mutate already-deployed tokens, preserving offering-level governance autonomy.
    /// @param newRegistry Address of the new deployed `IIdentityRegistry` contract.
    function setIdentityRegistry(address newRegistry) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newRegistry == address(0)) revert ZeroAddress();
        if (newRegistry.code.length == 0) revert RegistryNotContract(newRegistry);

        address previous = address(identityRegistry);
        if (newRegistry == previous) revert RegistryUnchanged(newRegistry);

        identityRegistry = IIdentityRegistry(newRegistry);
        emit DefaultRegistryUpdated(previous, newRegistry, msg.sender);
    }

    /// @notice Returns the total number of RWA offerings deployed by this factory.
    /// @return count Total count of deployed security tokens.
    function getOfferingCount() external view returns (uint256 count) {
        return _allTokens.length;
    }

    /// @notice Returns the deployed security token address at a given index.
    /// @param index Zero-based index into the list of deployed offerings.
    /// @return tokenAddress Address of the `RWASecurityToken` at `index`.
    function getOfferingAt(uint256 index) external view returns (address tokenAddress) {
        uint256 len = _allTokens.length;
        if (index >= len) revert IndexOutOfBounds(index, len);
        return _allTokens[index];
    }

    /// @notice Returns all security token addresses deployed by this factory.
    /// @return tokens Array of deployed `RWASecurityToken` addresses.
    function getAllOfferings() external view returns (address[] memory tokens) {
        return _allTokens;
    }
}
