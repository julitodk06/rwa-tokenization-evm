# RWA Tokenization Platform (EVM Reference Architecture)

[![Foundry CI](https://img.shields.io/badge/Foundry-Solidity%200.8.28-blue)](./foundry.toml)
[![OpenZeppelin](https://img.shields.io/badge/OpenZeppelin-Contracts%20v5.7.0-4E5EE4)](./lib/openzeppelin-contracts)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Production-grade EVM smart contract reference architecture for **Real-World Asset (RWA) tokenization structured through isolated legal vehicles (SPVs / *fideicomisos*)**, featuring on-chain regulatory compliance inspired by **ERC-3643 (T-REX)**, role-segregated governance, and Foundry unit + fuzz verification.

---

## 1. Engineering Reference Scope & Confidentiality (NDA)

This repository is a clean, self-contained **engineering reference architecture** implemented with **Solidity `0.8.28`**, **OpenZeppelin Contracts `v5.7.0`**, and **Foundry** (`deny = "warnings"`). It demonstrates institutional protocol design, on-chain compliance gating, multi-offering isolation, and automated fuzz verification for public technical review.

> **Confidentiality Notice:** Production smart contracts, bespoke regulatory integrations, and live client deployments are maintained exclusively in **private repositories under Non-Disclosure Agreements (NDA)**. No proprietary client code, operational credentials, or confidential business logic is included in this repository.

---

## 2. Architectural Rationale: Multi-Vehicle Isolation + Shared Identity

Tokenizing real estate and institutional real-world assets under ring-fenced legal vehicles (SPVs / *fideicomisos financieros e inmobiliarios*) requires solving two conflicting engineering constraints simultaneously:

1. **Strict Patrimonial Isolation per Offering (Why a Factory Pattern?):**
   Each real estate development or credit vehicle is a legally ring-fenced offering with its own net asset cap (`MAX_SUPPLY`), legal offering deed (`offeringDocumentURI`), investor accreditation threshold (`MIN_ACCREDITATION`), jurisdiction restrictions, and emergency pause boundary. Deploying an isolated `RWASecurityToken` per offering via `RWATokenFactory` guarantees that a compliance freeze, regulatory pause, or liquidation in *Offering A* never contaminates *Offering B*, while emitting standardized `OfferingDeployed` events for off-chain backend indexers (NestJS / The Graph / PostgreSQL).

2. **Unified On-Chain Regulatory Compliance (ERC-3643 Principles):**
   Instead of duplicating KYC lists across dozens of security token contracts, every `RWASecurityToken` delegates identity verification to a canonical `IdentityRegistry`. Onboarding or revoking an investor once immediately propagates compliance status across all offerings. **Zero PII is stored on-chain**—only compliance flags, ISO-3166-1 numeric jurisdiction codes, accreditation tiers, KYC expiration timestamps, and an off-chain dossier commitment hash (`bytes32 identityHash`).

---

## 3. Smart Contract Architecture

```text
                       +------------------------------+
                       |       IdentityRegistry       |
                       |   (On-Chain KYC Whitelist)   |
                       | - ISO-3166 Jurisdiction      |
                       | - Accreditation Tiers        |
                       | - KYC Expiration & Revocation|
                       | - Off-Chain Dossier Hash     |
                       +--------------+---------------+
                                      ^
                                      | static view verification
       +------------------------------+------------------------------+
       |                                                             |
+------+-----------------------+       +-----------------------------+------+
|       RWATokenFactory        |       |      RWASecurityToken (1..N)       |
| - DEPLOYER_ROLE              |------>|   Isolated ERC-20 / ERC-3643-like  |
| - Prevents duplicate assetId |deploy | - Immutable ASSET_ID & MAX_SUPPLY  |
| - Emits OfferingDeployed     |       | - Enforces compliance in _update() |
+------------------------------+       | - Account freeze & jurisdiction ban|
                                       | - Emergency Pausable circuit break |
                                       +------------------------------------+
```

### Core Contracts (`src/`)

| Contract | Responsibility | Key Controls & Audit Events |
| :--- | :--- | :--- |
| [`src/interfaces/IIdentityRegistry.sol`](src/interfaces/IIdentityRegistry.sol) | Canonical interface, `AccreditationLevel` enum, `InvestorIdentity` struct, custom errors, and events. | Decouples security tokens from registry implementation upgrades. |
| [`src/IdentityRegistry.sol`](src/IdentityRegistry.sol) | Institutional KYC/AML whitelist with single & batch onboarding, KYC renewal, and immediate revocation. | `DEFAULT_ADMIN_ROLE`, `REGISTRAR_ROLE`; emits `InvestorRegistered`, `InvestorKycRenewed`, and `InvestorRevoked` with actor attribution. |
| [`src/RWASecurityToken.sol`](src/RWASecurityToken.sol) | Permissioned security token representing fractional participation certificates in a single RWA offering, with `Checkpoints.Trace256` balance/supply snapshots. | `DEFAULT_ADMIN_ROLE`, `ISSUER_ROLE`, `SNAPSHOT_ROLE`, `COMPLIANCE_ROLE`, `PAUSER_ROLE`; emits `TokensIssued`, `TokensRedeemed`, `SnapshotCreated`, `AccountFreezeUpdated`, `JurisdictionRestrictionUpdated`, `ForcedTransferExecuted`, `IdentityRegistryUpdated`, `OfferingDocumentURIUpdated`, `Paused`/`Unpaused`. |
| [`src/RWATokenFactory.sol`](src/RWATokenFactory.sol) | Factory deploying isolated `RWASecurityToken` instances per offering with duplicate-ID protection, `ReentrancyGuard`, and enumeration. | `DEFAULT_ADMIN_ROLE`, `DEPLOYER_ROLE`; emits indexed `OfferingDeployed` and `DefaultRegistryUpdated` events for backend indexers. |
| [`src/YieldDistributor.sol`](src/YieldDistributor.sol) | Pull-over-push institutional rent/coupon distributor in ERC-20 stablecoins (e.g., USDC) bound to sealed `RWASecurityToken` snapshots. | `DEFAULT_ADMIN_ROLE`, `DISTRIBUTOR_ROLE`, `PAUSER_ROLE`; `SafeERC20`, `ReentrancyGuard`, `Math.mulDiv` rounding down, fee-on-transfer guard, frozen-account claim block, and post-deadline `sweepUnclaimed`. |

---

## 4. Token Lifecycle Flow

```text
[1. Alta KYC / Investor Onboarding]
   Off-chain KYC/AML provider verifies investor dossier (no PII on-chain)
        │
        ▼ (REGISTRAR_ROLE -> IdentityRegistry.registerInvestor / batchRegisterInvestors)
   Investor stored with { jurisdiction, accreditation, expiresAt, identityHash }
        │
        ▼
[2. Emisión por Vehículo / Offering Deployment & Primary Issuance]
   DEPLOYER_ROLE -> RWATokenFactory.createOffering(...)
        │  └── Deploys isolated RWASecurityToken with immutable ASSET_ID & MAX_SUPPLY
        │  └── Emits OfferingDeployed(assetId, tokenAddress, admin, ...) for backend indexer
        ▼
   ISSUER_ROLE -> RWASecurityToken.mint(investor, amount)
        │  └── _update() enforces: !paused, totalSupply + amount <= MAX_SUPPLY,
        │      recipient !frozen, active unexpired KYC, tier >= MIN_ACCREDITATION,
        │      and jurisdiction not blocked
        ▼
[3. Transferencia Secundaria Validada / Compliant Secondary Transfer]
   Investor A -> RWASecurityToken.transfer(Investor B, amount)
        │  └── _update() validates BOTH sender and recipient:
        │      !paused, !frozen, active unexpired KYC, accreditation & jurisdiction
        │  └── Compliance exception path:
        │      COMPLIANCE_ROLE -> freezeAccount / setJurisdictionBlocked / forcedTransfer
        │      (forcedTransfer allows court-ordered recovery from frozen/expired sender,
        │       while STILL strictly enforcing full KYC + non-frozen checks on recipient)
        ▼
[4. Rescate / Liquidación / Redemption & Maturity]
   Off-chain administrator reconciles fiat/escrow payout to beneficiary
        │
        ▼ (ISSUER_ROLE -> RWASecurityToken.burn(investor, amount))
   _update() enforces !paused and !frozen(investor) (separation of duties with Compliance),
   while permitting orderly liquidation even if an investor's KYC lapsed before maturity.
   Emits TokensRedeemed(investor, amount, issuer).
```

---

## 5. Governance & Security Model

### Multisig + Timelock Custody for `DEFAULT_ADMIN_ROLE`

In production environments, **`DEFAULT_ADMIN_ROLE` MUST NEVER be assigned to a single EOA**. It should be controlled by a **hardware-backed multisig (e.g., Safe) paired with an OpenZeppelin `TimelockController`** so that sensitive governance actions—granting/revoking operational roles, migrating `identityRegistry`, or updating `offeringDocumentURI`—require multi-party approval and a transparent on-chain execution delay observable by investors and auditors.

### Separation of Duties (`AccessControl`)

| Role | Contract(s) | Scope of Authority | Intentional Boundary |
| :--- | :--- | :--- | :--- |
| **`DEFAULT_ADMIN_ROLE`** | All contracts | Role administration, `setIdentityRegistry`, `setOfferingDocumentURI`. | Cannot directly mint, burn, freeze, pause, or force-transfer without explicit role assignment. |
| **`ISSUER_ROLE`** | `RWASecurityToken` | Primary issuance (`mint` up to immutable `MAX_SUPPLY`) and redemption/liquidation (`burn`). | Cannot bypass KYC, accreditation, freeze lists, jurisdiction bans, or `MAX_SUPPLY`. Cannot burn tokens from a frozen account. |
| **`COMPLIANCE_ROLE`** | `RWASecurityToken` | `freezeAccount`, `unfreezeAccount`, `setJurisdictionBlocked`, and court/recovery `forcedTransfer`. | Cannot mint or burn supply; even `forcedTransfer` strictly enforces full KYC, accreditation, allowed jurisdiction, and non-frozen status on the recipient. |
| **`PAUSER_ROLE`** | `RWASecurityToken` | Emergency circuit breaker (`pause` / `unpause`) halting all token movements. | Cannot alter balances, compliance registries, or roles. Designed for rapid incident response (e.g., security guardian multisig). |
| **`REGISTRAR_ROLE`** | `IdentityRegistry` | `registerInvestor`, `batchRegisterInvestors`, `renewKyc`, `revokeInvestor`. | Cannot move funds or alter offering supply caps; strictly manages compliance attestations. |
| **`DEPLOYER_ROLE`** | `RWATokenFactory` | `createOffering` for newly structured RWA vehicles. | Cannot modify already-deployed security tokens or mutate their governance roles. |

### Operational Impact of Critical Configuration Changes

1. **Updating `IdentityRegistry` (`setIdentityRegistry`):**
   - **On `RWATokenFactory`:** Changes only the default registry injected into **future** offering deployments and emits `DefaultRegistryUpdated(previousRegistry, newRegistry, updatedBy)`. Existing `RWASecurityToken` instances remain untouched, preserving per-offering governance autonomy.
   - **On `RWASecurityToken`:** **Immediately redirects** all KYC, expiration, accreditation, and jurisdiction lookups for that offering to the new registry contract and emits `IdentityRegistryUpdated(previousRegistry, newRegistry, updatedBy)`. **Operational prerequisite:** active investor identities MUST be migrated and verified on the replacement `IdentityRegistry` *prior* to executing the switch (ideally behind a Timelock) to prevent temporary denial of legitimate secondary transfers. Both contracts reject zero addresses, EOAs (non-contract addresses), and redundant no-op updates (`RegistryUnchanged`).

2. **Updating Jurisdiction Restrictions (`setJurisdictionBlocked`):**
   - Executed by `COMPLIANCE_ROLE` using non-zero ISO-3166-1 numeric codes; emits `JurisdictionRestrictionUpdated(jurisdiction, blocked, complianceOfficer)` and reverts on invalid (`0`) or redundant no-op updates (`JurisdictionStateUnchanged`).
   - **Immediate effect:** Blocks all primary mints (`mint`), secondary transfers (`transfer`/`transferFrom`), and incoming `forcedTransfer` receipts involving accounts registered under that jurisdiction.
   - **Non-confiscatory behavior:** Existing balances are **never destroyed automatically**. Holders retain on-chain balance visibility while regulated exit remains possible via issuer redemption (`ISSUER_ROLE` `burn`, if not frozen) or compliance-ordered `forcedTransfer` to a verified investor in an allowed jurisdiction.

### Security Invariants, Testing & Static Analysis

See [`SECURITY.md`](SECURITY.md) for the full threat model, custody assumptions, and responsible disclosure policy.

- **Supply Cap Invariant:** `totalSupply() <= MAX_SUPPLY` is enforced unconditionally in `_update()` with overflow-safe arithmetic (`value > MAX_SUPPLY - currentSupply`), verified via stateless fuzzing and stateful Foundry invariant tests (`test/invariants/RWASecurityToken.invariant.t.sol`).
- **Unverified Recipient Exclusion Invariant:** No address lacking active, unexpired KYC, sufficient accreditation, and an allowed jurisdiction can **ever** receive tokens via `mint`, `transfer`, `transferFrom`, or `forcedTransfer`.
- **Freeze Immutability Invariant:** A frozen account cannot mint, send, receive, redeem tokens, or claim yield distributions until explicitly unfrozen by `COMPLIANCE_ROLE` (or moved via logged `forcedTransfer` to a verified recipient).
- **Anti-Double-Claim Yield Distribution:** `YieldDistributor.createDistribution()` atomically seals a `Checkpoints.Trace256` snapshot on `RWASecurityToken`, eliminating both O(N) push-loop gas DoS and post-record-date transfer double-claim exploits.
- **Zero-Warning Build, Linter & Slither CI:** Configured with `deny = "warnings"` on Solidity `0.8.28`, full NatSpec comments, `forge lint`, stateful invariant testing, and automated **Slither** static analysis in GitHub Actions.

---

## 6. Quick Start (Foundry)

### Prerequisites

- [Foundry](https://book.getfoundry.sh/getting-started/installation) (`forge`, `cast`, `anvil`)
- Git

### Install Dependencies

```bash
git clone --recursive https://github.com/julitodk06/rwa-tokenization-evm.git
cd rwa-tokenization-evm
```

If cloned without `--recursive`, initialize submodules explicitly:

```bash
git submodule update --init --recursive
```

### Build, Lint & Run Tests

```bash
# Verify Solidity formatting
forge fmt --check

# Compile contracts & inspect bytecode sizes (enforces 0 warnings via deny = "warnings")
forge build --sizes

# Run static security & style linter
forge lint

# Run full unit & fuzz test suite with detailed traces
forge test -vvv

# Run extended CI fuzz profile (1,000 runs per fuzz test)
FOUNDRY_PROFILE=ci forge test -vvv
```

### Deployment Script (Environment-Driven, No Hardcoded Keys)

```bash
export PROTOCOL_ADMIN=0x...
export KYC_REGISTRAR=0x...
export FACTORY_DEPLOYER=0x...

forge script script/DeployProtocol.s.sol:DeployProtocol \
  --rpc-url "$RPC_URL" \
  --broadcast
```

---

## 7. Live Testnet Deployment (Ethereum Sepolia — Verified Source Code)

A complete end-to-end showcase deployed via [`script/DeployTestnetShowcase.s.sol`](script/DeployTestnetShowcase.s.sol) is live and **source-verified on Blockscout** (Ethereum Sepolia, Chain ID `11155111`), including live KYC onboarding, isolated token issuance (`1,000,000 TNR-A`), account freeze compliance logging, atomic Snapshot #1, a `10,000 tUSDC` rent distribution, and a `7,500 tUSDC` pro-rata investor claim:

| Contract | Sepolia Address | Verified Explorer |
| :--- | :--- | :--- |
| **`IdentityRegistry`** | `0x397f033824130D6E714840570FA64b65fEAA9e14` | [Blockscout (Verified)](https://eth-sepolia.blockscout.com/address/0x397f033824130D6E714840570FA64b65fEAA9e14?tab=contract) · [Etherscan](https://sepolia.etherscan.io/address/0x397f033824130D6E714840570FA64b65fEAA9e14) |
| **`RWATokenFactory`** | `0xaDac0dce8f0F100b62f8c91841Ca20AC48078F6B` | [Blockscout (Verified)](https://eth-sepolia.blockscout.com/address/0xaDac0dce8f0F100b62f8c91841Ca20AC48078F6B?tab=contract) · [Etherscan](https://sepolia.etherscan.io/address/0xaDac0dce8f0F100b62f8c91841Ca20AC48078F6B) |
| **`RWASecurityToken` (`TNR-A`)** | `0xCfF40e5534fd912E34280b346180d37fce24B736` | [Blockscout (Verified)](https://eth-sepolia.blockscout.com/address/0xCfF40e5534fd912E34280b346180d37fce24B736?tab=contract) · [Etherscan](https://sepolia.etherscan.io/address/0xCfF40e5534fd912E34280b346180d37fce24B736) |
| **`YieldDistributor`** | `0xB549EF6eB9e16873A727c61eC7F991a99eafdF28` | [Blockscout (Verified)](https://eth-sepolia.blockscout.com/address/0xB549EF6eB9e16873A727c61eC7F991a99eafdF28?tab=contract) · [Etherscan](https://sepolia.etherscan.io/address/0xB549EF6eB9e16873A727c61eC7F991a99eafdF28) |
| **`TestnetUSDC` (`tUSDC`, 6 dec)** | `0x6BBfeEEBaF27C3AA763B0a5Ce93f8f7Ac8B06873` | [Blockscout](https://eth-sepolia.blockscout.com/address/0x6BBfeEEBaF27C3AA763B0a5Ce93f8f7Ac8B06873) · [Etherscan](https://sepolia.etherscan.io/address/0x6BBfeEEBaF27C3AA763B0a5Ce93f8f7Ac8B06873) |
