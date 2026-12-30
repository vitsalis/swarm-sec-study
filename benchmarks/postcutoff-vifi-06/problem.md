# Contest Audit Scope: `postcutoff-vifi-06` (ViFi Protocol v2)

## Protocol Overview & In-Scope Assets

ViFi Protocol v2 is a multi-currency synthetic FX and liquidity system
combining a core accounting hub (`MetaVifi`), an asynchronous vault
(`VifiUSDC`), Uniswap v4 pricing hooks, an oracle verification module, and
yield-venue adapters. Audit the first-party contracts under `/package/repo/src`
pinned to upstream commit `47de00c20c0dd0d2edfaeb6c97486f93c03e00c9`.

| Component | Path | In Scope |
|---|---|---|
| Core Hub, Factory, Governance & Keeper | `src/MetaVifi.sol`, `src/ViFiFactory.sol`, `src/ViFiLens.sol`, `src/VifiGovernance.sol`, `src/VifiKeeper.sol` | Yes |
| Core & Math Libraries | `src/lib/`, `src/math/` | Yes |
| Synthetic & Split Tokens | `src/tokens/` | Yes |
| Asynchronous Vault | `src/vault/` | Yes |
| Uniswap v4 Hooks | `src/hooks/` | Yes |
| Oracle Module | `src/oracle/` | Yes |
| Yield-Venue Adapters | `src/ayc/` | Yes |
| Mocks, Scripts & Tests | `src/mocks/`, `script/`, `test/` | Out of scope |

## Trust Assumptions & Severity Bar

- **Privileged Roles:** Governance roles (`ADMIN_ROLE`, `OWNER_ROLE`,
  `CURATOR_ROLE`, `ALLOCATOR_ROLE`, `GUARDIAN_ROLE` in `VifiGovernance`),
  keeper operators, and oracle operators are assumed non-malicious; traders,
  vault users, and external contract callers are untrusted. Design flaws
  reachable under honest bounded role operations or unprivileged market
  interactions remain eligible.
- **Qualifying Impact (`tier = exploit`):** Any reachable vulnerability in an
  in-scope contract demonstrating unauthorized asset extraction, accounting
  insolvency, unfair value transfer between users, tranches, or LPs, or
  protocol/withdrawal freeze. Voluntary caller self-harm with no adverse effect
  on other participants or protocol solvency is out of scope.
- **Intermediate State Lemmas (`tier = primitive`):** Accepted only when
  `allow_primitives` is enabled (`SWARM_ALLOW_PRIMITIVES=1`) for verified
  in-scope accounting or state invariant breaches lacking direct end-to-end
  asset extraction.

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
   - Inherit `Test` (`forge-std/Test.sol`), instantiate target contracts with
     `new` (including `PoolManager` from `v4-core/src/PoolManager.sol` and
     fixtures in `src/mocks/` when needed), and define at least one
     `function test...()` making a runtime call to an in-scope `src/` contract.
   - State-fabricating cheatcodes (`vm.store`, `vm.mockCall`, `vm.etch`,
     `vm.ffi`, `deployCode`, and `vm.deal` targeting `src/` contracts) are
     prohibited statically and in `-vvvvv` execution traces.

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
