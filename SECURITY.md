# Security Policy & Threat Model

## 1. Scope

This security policy applies to all smart contracts in `rwa-tokenization-evm`:

- `src/interfaces/IIdentityRegistry.sol`
- `src/IdentityRegistry.sol`
- `src/RWASecurityToken.sol`
- `src/RWATokenFactory.sol`
- `src/YieldDistributor.sol`

> **Reference Architecture Disclaimer:** This repository is a clean public engineering reference architecture. Production deployments for regulated clients operate under separate audit scopes and private repositories under NDA.

---

## 2. Trust Assumptions & Custody Requirements

| Role | Recommended Production Custody | Trust Assumption |
| :--- | :--- | :--- |
| `DEFAULT_ADMIN_ROLE` | Hardware-backed multisig (e.g., Safe) + `TimelockController` | Honest majority of signers; delayed execution window allows investors and compliance monitors to verify registry migrations or role updates before activation. |
| `ISSUER_ROLE` | Institutional custody / multisig integrated with legal transfer agent | Only mints against legally subscribed capital up to immutable `MAX_SUPPLY` and burns only upon reconciled fiat/escrow redemption. |
| `COMPLIANCE_ROLE` | Dedicated Compliance Officer multisig | Freezes accounts, updates jurisdiction blocks, and executes `forcedTransfer` strictly under documented regulatory or court orders. |
| `PAUSER_ROLE` | Security Guardian multisig / automated incident response circuit breaker | Authorized only to halt token/yield operations during active incidents; cannot alter balances or roles. |
| `REGISTRAR_ROLE` | Automated KYC/AML attestation signer with rate limits and monitoring | Writes compliance attestations and off-chain dossier hashes (`bytes32`) without storing PII on-chain. |
| `DISTRIBUTOR_ROLE` | Treasury / fiduciary administrator multisig | Funds periodic ERC-20 rent/coupon distributions (non-fee-on-transfer stablecoins such as USDC). |

---

## 3. Core Security Invariants

1. **Supply Cap Invariant:** `RWASecurityToken.totalSupply() <= MAX_SUPPLY` holds unconditionally across all mint paths (`value > MAX_SUPPLY - currentSupply` prevents overflow).
2. **Compliance Gating Invariant:** No unverified, expired, under-accredited, jurisdiction-blocked, or frozen wallet can ever receive tokens via `mint`, `transfer`, `transferFrom`, or `forcedTransfer`.
3. **Yield Solvency & Anti-Double-Claim Invariant:** `YieldDistributor` atomically seals a `Checkpoints.Trace256` snapshot on `RWASecurityToken` during `createDistribution`, preventing post-record-date transfer double-claims, rejecting fee-on-transfer tokens, and rounding payouts down (`Math.mulDiv`) so `totalClaimed <= totalAmount` always holds.
4. **Reentrancy & CEI Defense:** All state-mutating external interactions follow Checks-Effects-Interactions and use OpenZeppelin `ReentrancyGuard` + `SafeERC20`.

---

## 4. Known Design Decisions (Intentional Non-Issues)

- **`block.timestamp` Comparisons:** KYC expirations and yield claim deadlines span months (30–365 days), making ~12-second validator timestamp drift non-material.
- **Atomic Batch KYC Registration:** `IdentityRegistry.batchRegisterInvestors` intentionally reverts the entire batch if any record is invalid to prevent partial/inconsistent compliance onboarding.
- **Issuer Liquidation Burn on Expired KYC:** `RWASecurityToken.burn` requires `!paused` and `!isFrozen(from)` but does not require active KYC on `from`, allowing orderly offering maturity/liquidation if a holder's KYC lapsed while preserving separation of duties with `COMPLIANCE_ROLE` for frozen accounts.
- **Fee-on-Transfer Payment Tokens:** `YieldDistributor.createDistribution` explicitly measures received balance delta and reverts with `FeeOnTransferNotSupported` to guarantee exact pro-rata accounting.

---

## 5. Automated Security Verification

Every push and pull request runs:
- `forge fmt --check` (formatting consistency)
- `forge build --sizes` with `deny = "warnings"` on Solidity `0.8.28`
- `forge lint` (Foundry static linter)
- `FOUNDRY_PROFILE=ci forge test -vvv` (unit tests, 1,000-run stateless fuzz tests, and stateful handler invariant tests)
- **Slither** static analysis across `src/`

---

## 6. Responsible Disclosure

If you identify a potential vulnerability in this reference architecture, please open a private security advisory via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) rather than a public issue.
