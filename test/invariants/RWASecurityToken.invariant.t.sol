// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {IdentityRegistry} from "../../src/IdentityRegistry.sol";
import {IIdentityRegistry} from "../../src/interfaces/IIdentityRegistry.sol";
import {RWASecurityToken} from "../../src/RWASecurityToken.sol";

/// @title RWASecurityTokenHandler
/// @notice Stateful fuzzing handler executing arbitrary compliance, issuance, transfer, freeze,
///         revocation, and pause sequences against `RWASecurityToken` and `IdentityRegistry`.
contract RWASecurityTokenHandler is Test {
    IdentityRegistry public immutable REGISTRY;
    RWASecurityToken public immutable TOKEN;

    address public immutable REGISTRAR;
    address public immutable ISSUER;
    address public immutable COMPLIANCE;
    address public immutable PAUSER;

    address[] public actors;
    address[] public unverifiedActors;

    uint256 public ghostTotalMinted;
    uint256 public ghostTotalBurned;

    constructor(
        IdentityRegistry registry_,
        RWASecurityToken token_,
        address registrar_,
        address issuer_,
        address compliance_,
        address pauser_
    ) {
        REGISTRY = registry_;
        TOKEN = token_;
        REGISTRAR = registrar_;
        ISSUER = issuer_;
        COMPLIANCE = compliance_;
        PAUSER = pauser_;

        actors.push(makeAddr("inv1"));
        actors.push(makeAddr("inv2"));
        actors.push(makeAddr("inv3"));
        actors.push(makeAddr("inv4"));

        unverifiedActors.push(makeAddr("unverified1"));
        unverifiedActors.push(makeAddr("unverified2"));

        uint64 expiry = uint64(block.timestamp + 365 days);
        vm.startPrank(REGISTRAR);
        for (uint256 i = 0; i < actors.length; ++i) {
            REGISTRY.registerInvestor(
                actors[i],
                32,
                IIdentityRegistry.AccreditationLevel.INSTITUTIONAL,
                expiry,
                keccak256(abi.encode("kyc", i))
            );
        }
        vm.stopPrank();
    }

    function mint(uint256 actorSeed, uint256 rawAmount) external {
        address to = actors[actorSeed % actors.length];
        uint256 remaining = TOKEN.remainingSupplyCap();
        if (remaining == 0) return;

        uint256 amount = bound(rawAmount, 1, remaining);
        vm.prank(ISSUER);
        try TOKEN.mint(to, amount) {
            ghostTotalMinted += amount;
        } catch {}
    }

    function mintToUnverified(uint256 unverifiedSeed, uint256 rawAmount) external {
        address to = unverifiedActors[unverifiedSeed % unverifiedActors.length];
        uint256 amount = bound(rawAmount, 1, TOKEN.MAX_SUPPLY());
        vm.prank(ISSUER);
        try TOKEN.mint(to, amount) {
            ghostTotalMinted += amount;
        } catch {}
    }

    function transfer(uint256 fromSeed, uint256 toSeed, uint256 rawAmount) external {
        address from = actors[fromSeed % actors.length];
        address to = actors[toSeed % actors.length];
        uint256 bal = TOKEN.balanceOf(from);
        if (bal == 0) return;

        uint256 amount = bound(rawAmount, 1, bal);
        vm.prank(from);
        try TOKEN.transfer(to, amount) returns (bool) {} catch {}
    }

    function transferToUnverified(uint256 fromSeed, uint256 unverifiedSeed, uint256 rawAmount) external {
        address from = actors[fromSeed % actors.length];
        address to = unverifiedActors[unverifiedSeed % unverifiedActors.length];
        uint256 bal = TOKEN.balanceOf(from);
        if (bal == 0) return;

        uint256 amount = bound(rawAmount, 1, bal);
        vm.prank(from);
        try TOKEN.transfer(to, amount) returns (bool) {} catch {}
    }

    function burn(uint256 actorSeed, uint256 rawAmount) external {
        address from = actors[actorSeed % actors.length];
        uint256 bal = TOKEN.balanceOf(from);
        if (bal == 0) return;

        uint256 amount = bound(rawAmount, 1, bal);
        vm.prank(ISSUER);
        try TOKEN.burn(from, amount) {
            ghostTotalBurned += amount;
        } catch {}
    }

    function toggleFreeze(uint256 actorSeed) external {
        address target = actors[actorSeed % actors.length];
        bool frozenNow = TOKEN.isFrozen(target);
        vm.prank(COMPLIANCE);
        if (frozenNow) {
            TOKEN.unfreezeAccount(target);
        } else {
            TOKEN.freezeAccount(target);
        }
    }

    function toggleKyc(uint256 actorSeed) external {
        address target = actors[actorSeed % actors.length];
        bool verifiedNow = REGISTRY.isVerified(target);
        vm.prank(REGISTRAR);
        if (verifiedNow) {
            REGISTRY.revokeInvestor(target, "Invariant toggle");
        } else {
            REGISTRY.registerInvestor(
                target,
                32,
                IIdentityRegistry.AccreditationLevel.INSTITUTIONAL,
                uint64(block.timestamp + 365 days),
                keccak256(abi.encode("re-kyc", target))
            );
        }
    }

    function togglePause() external {
        bool pausedNow = TOKEN.paused();
        vm.prank(PAUSER);
        if (pausedNow) {
            TOKEN.unpause();
        } else {
            TOKEN.pause();
        }
    }

    function actorCount() external view returns (uint256) {
        return actors.length;
    }

    function unverifiedCount() external view returns (uint256) {
        return unverifiedActors.length;
    }
}

/// @title RWASecurityTokenInvariantTest
/// @notice Stateful Foundry invariant test suite asserting protocol-wide supply, conservation,
///         and compliance guarantees across randomized call sequences.
contract RWASecurityTokenInvariantTest is StdInvariant, Test {
    IdentityRegistry internal registry;
    RWASecurityToken internal token;
    RWASecurityTokenHandler internal handler;

    uint256 internal constant MAX_SUPPLY = 1_000_000 ether;

    function setUp() public {
        vm.warp(1_750_000_000);
        address admin = makeAddr("admin");
        address registrar = makeAddr("registrar");
        address issuer = makeAddr("issuer");
        address compliance = makeAddr("compliance");
        address pauser = makeAddr("pauser");

        registry = new IdentityRegistry(admin, registrar);
        RWASecurityToken.TokenConfig memory cfg = RWASecurityToken.TokenConfig({
            name: "Invariant RWA Token",
            symbol: "IRWA",
            assetId: keccak256("INVARIANT-ASSET-01"),
            offeringDocumentURI: "ipfs://QmInvariant",
            maxSupply: MAX_SUPPLY,
            identityRegistry: address(registry),
            minAccreditation: IIdentityRegistry.AccreditationLevel.ACCREDITED,
            admin: admin,
            issuer: issuer,
            compliance: compliance,
            pauser: pauser
        });
        token = new RWASecurityToken(cfg);
        handler = new RWASecurityTokenHandler(registry, token, registrar, issuer, compliance, pauser);

        targetContract(address(handler));
    }

    /// @notice Supply invariant: `totalSupply()` NEVER exceeds `MAX_SUPPLY`.
    function invariant_TotalSupplyNeverExceedsMaxSupply() public view {
        assertLe(token.totalSupply(), MAX_SUPPLY);
        assertEq(token.totalSupply() + token.remainingSupplyCap(), MAX_SUPPLY);
    }

    /// @notice Conservation invariant: sum of all holder balances ALWAYS equals `totalSupply()`
    ///         and matches `ghostTotalMinted - ghostTotalBurned`.
    function invariant_SupplyConservationHolds() public view {
        uint256 sum = 0;
        uint256 n = handler.actorCount();
        for (uint256 i = 0; i < n; ++i) {
            sum += token.balanceOf(handler.actors(i));
        }
        uint256 u = handler.unverifiedCount();
        for (uint256 j = 0; j < u; ++j) {
            sum += token.balanceOf(handler.unverifiedActors(j));
        }

        assertEq(sum, token.totalSupply());
        assertEq(token.totalSupply(), handler.ghostTotalMinted() - handler.ghostTotalBurned());
    }

    /// @notice Compliance invariant: never-verified accounts ALWAYS hold zero balance.
    function invariant_UnverifiedAccountsAlwaysHaveZeroBalance() public view {
        uint256 u = handler.unverifiedCount();
        for (uint256 j = 0; j < u; ++j) {
            assertEq(token.balanceOf(handler.unverifiedActors(j)), 0);
        }
    }
}
