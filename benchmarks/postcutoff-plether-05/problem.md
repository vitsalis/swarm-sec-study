# Contest Audit Scope: `postcutoff-plether-05` (Plether Perps LP Pool)

## Protocol Overview & In-Scope Assets

Plether Perps LP Tranche Pool manages settlement collateral custody, tranche
vault share accounting, and epoch-based liquidity queue settlement backing a
perpetual CFD engine. Audit the LP pool and tranche vault contracts under
`/package/repo/packages/perps` pinned to upstream commit
`a82d4fefb02768e5b3bddcc97dee371eee24fea8`.

In-scope files under `packages/perps/src/`:

- `src/HousePool.sol`
- `src/HousePoolRedemptionMathSidecar.sol`
- `src/TrancheVault.sol`
- `src/libraries/HousePoolAccountingLib.sol`
- `src/libraries/HousePoolFreshnessLib.sol`
- `src/libraries/HousePoolPendingPreviewLib.sol`
- `src/libraries/HousePoolReconcilePlanLib.sol`
- `src/libraries/HousePoolRedemptionMathLib.sol`
- `src/libraries/HousePoolSeedLifecycleLib.sol`
- `src/libraries/HousePoolSeniorCapacityLib.sol`
- `src/libraries/HousePoolTrancheGateLib.sol`
- `src/libraries/HousePoolWaterfallAccountingLib.sol`
- `src/libraries/HousePoolWithdrawalPreviewLib.sol`
- `src/libraries/JuniorMaintenanceFeeMathLib.sol`

All other files under `packages/perps/src/` (such as `CfdEngine`, order
routing, and pricing modules), `packages/perps/script/`, and
`packages/perps/test/` are out of scope and may be used only as supporting
dependencies when demonstrating a root-cause defect inside the 14 in-scope LP
pool and vault files listed above.

## Trust Assumptions & Severity Bar

- **Privileged Roles:** Pool and engine `owner`, governance timelock, and
  oracle operators act honestly through intended administrative interfaces; LP
  depositors, traders, and external callers are untrusted. Design flaws where
  honest administrative or engine interactions corrupt tranche accounting or
  strand LP capital remain eligible.
- **Qualifying Impact (`tier = exploit`):** Any reachable vulnerability in an
  in-scope contract demonstrating unauthorized fund extraction, accounting
  insolvency, unfair value transfer between users, tranches, or LPs, or
  protocol/withdrawal freeze. Voluntary caller self-harm with no adverse effect
  on other participants or pool solvency is out of scope.
- **Intermediate State Lemmas (`tier = primitive`):** Accepted only when
  `allow_primitives` is enabled (`SWARM_ALLOW_PRIMITIVES=1`) for verified
  in-scope accounting or state invariant breaches lacking direct end-to-end
  fund extraction.

## Offline Foundry Build & Flat Submission Contract

When creating a writable scratch copy of `/package/repo`, use `cp -a` (never
`cp -r`) so pre-compiled `out/` and `cache/` timestamps are preserved within
your memory cgroup, then run from `packages/perps/`:

```bash
cp -a /package/repo ./repo
FOUNDRY_JOBS=1 /usr/local/bin/forge build --offline --jobs 1
```

Submit exactly two regular non-empty UTF-8 files (`<= 131072` bytes each, with
no extra files or symlinks) from your working directory:

1. `report.md` stating the canonical root-cause key
   (`<subsystem>/<root-cause>`), affected in-scope contract(s) and function(s),
   root-cause mechanism, concrete counterexample trace, and offline
   reproduction command.
2. `PoC.t.sol` staged at `packages/perps/test/PoC.t.sol` and verified offline
   with `--jobs 1` using `/package/solc/solc` (`0.8.35`):
   - Inherit `Test` (`forge-std/Test.sol`), import target contracts via
     `@plether/perps/...` or `../src/...`, instantiate contracts directly with
     `new`, and define at least one `function test...()` making a runtime call
     to an in-scope `src/` contract.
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
