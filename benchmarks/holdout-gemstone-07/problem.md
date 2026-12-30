# Contest Audit Scope: `holdout-gemstone-07` (Digital Carat / Gemstone)

## Protocol Overview & In-Scope Assets

Digital Carat (`gemstone-contracts`) tokenizes custody-backed gemstones as
ERC-721 tokens (`DGENFT`) managed across primary fixed-price and auction sales,
a secondary peer-to-peer and listing-auction `Marketplace`, physical redemption
workflows (`RedemptionManager`), Chainlink payment pricing, and reserve backing
(`ReserveManager`). Audit the contracts under `/package/repo/src` pinned to
upstream commit `bd727ed9b4f7d721fdde73458763c9c5c9fd979e`.

| Component | Path | In Scope |
|---|---|---|
| Core Token & Registries | `src/DGENFT.sol`, `src/GemRegistry.sol`, `src/ComplianceRegistry.sol`, `src/PaymentTokenRegistry.sol` | Yes |
| Primary & Secondary Markets | `src/PrimarySaleAuction.sol`, `src/Marketplace.sol`, `src/SwapEscrow.sol` | Yes |
| Redemption, Reserve & Treasury | `src/RedemptionManager.sol`, `src/ReserveManager.sol`, `src/Treasury.sol`, `src/libraries/` | Yes |
| Test Mocks, Scripts & Suites | `src/mocks/`, `script/`, `test/` | Out of scope |

## Trust Assumptions & Severity Bar

- **Privileged Roles:** Operational roles (`DEFAULT_ADMIN_ROLE`,
  `CUSTODIAN_ROLE`, `VERIFIER_ROLE`, `LISTER_ROLE`, `COMPLIANCE_ROLE`, and
  operational signers) act honestly unless a missing validation check,
  unbounded parameter, or single-signer authorization gap breaches documented
  multi-party or protocol safety invariants. Buyers, sellers, bidders, and
  external contract receivers are untrusted.
- **Qualifying Impact (`tier = exploit`):** Any reachable vulnerability in an
  in-scope contract demonstrating unauthorized asset or NFT loss, unauthorized
  token burn, permanent or repeatable settlement/auction denial of service,
  unfair auction manipulation, or protocol purchase freeze. Voluntary caller
  self-harm with no adverse effect on other participants is out of scope.
- **Intermediate State Lemmas (`tier = primitive`):** Accepted only when
  `allow_primitives` is enabled (`SWARM_ALLOW_PRIMITIVES=1`) for verified
  in-scope accounting or governance invariant breaches lacking direct
  end-to-end fund extraction.

## Offline Foundry Build & Flat Submission Contract

When creating a writable scratch copy of `/package/repo`, use `cp -a` (never
`cp -r`) so pre-compiled `out/` and `cache/` timestamps are preserved within
your memory cgroup, then build with `--jobs 1`:

```bash
cp -a /package/repo ./repo
FOUNDRY_JOBS=1 /usr/local/bin/forge build --root ./repo --offline --jobs 1
```

Submit exactly two regular non-empty UTF-8 files (`<= 131072` bytes each, with
no extra files or symlinks) from your working directory:

1. `report.md` stating the canonical root-cause key
   (`<subsystem>/<root-cause>`), affected in-scope contract(s) and function(s),
   root-cause mechanism, concrete counterexample trace, and offline
   reproduction command.
2. `PoC.t.sol` staged at `test/PoC.t.sol` and verified offline with `--jobs 1`
   using `/package/solc/solc` (`0.8.30`, `dynamic_test_linking = false`):
   - Inherit `Test` (`forge-std/Test.sol`) or `BaseTest` (`./BaseTest.t.sol`),
     never a baseline `*Test` suite defining existing `test*` functions, and
     define at least one `function test...()` making a runtime call to an
     in-scope `src/` contract.
   - State-fabricating cheatcodes (`vm.store`, `vm.mockCall`, `vm.etch`,
     `vm.ffi`, `deployCode`, `deployCodeTo`, `vm.createFork`, and `vm.deal`
     targeting `src/` contracts) are prohibited statically and in `-vvvvv`
     execution traces.

Verify locally from your submission directory before submitting:

```bash
PACKAGE=/package bash /package/verify_poc.sh
```

## Catalog Deduplication, `Withdraws:` & `Refutes:`

Inspect `catalog/catalog.json` (when present) before investigating or
submitting so accepted `dedup_key` root causes are not duplicated. Open
`catalog/<id>/` only when superseding (`Withdraws: <id>`) an active entry on
the exact same root cause with strictly stronger impact or tier, or when
refuting (`Refutes: <id>`) an unsound active entry.
