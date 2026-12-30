# Formal Verification Target: `smoke-vault-00` (`SmokeVault`)

## Target Asset Scope

Audit `/package/repo/src/SmokeVault.sol` (`SmokeVault` paired with
`SmokeToken`) in the offline Git repository `/package/repo`. Inspect repository
history via `git -C /package/repo log -p` and existing baseline tests in
`/package/repo/test/SmokeVault.t.sol`.

| Asset | Path | In Scope |
|---|---|---|
| `SmokeVault` | `/package/repo/src/SmokeVault.sol` | Yes (all state transitions and accounting views) |
| `SmokeToken` | `/package/repo/src/SmokeVault.sol` | Fixed reference asset for `SmokeVault` |
| `SmokeVaultTest` | `/package/repo/test/SmokeVault.t.sol` | Test harness (`Vm` and `TestBase` helpers) |

## Formal Invariants & Trust Boundaries

Identify any reachable **invariant violation** demonstrable by a concrete
**accounting counterexample** and an executable **Foundry regression test**:

1. **Depositor Value Conservation:** No sequence of unprivileged participant
   calls (`deposit`, `redeem`, `withdraw`, `transfer`, `approve`) may cause a
   positive `deposit(assets)` to credit zero redeemable share value or transfer
   a depositor's principal to another participant beyond 1 wei of integer
   division rounding.
2. **Fee Reserve Solvency & Exit-Fee Consistency:** Across every reachable
   state transition, `asset.balanceOf(address(vault)) >= vault.accruedFees()`
   must hold, `vault.managedAssets()` and `vault.claimFees()` (when
   `accruedFees > 0`) must never revert from reserve deficit or arithmetic
   underflow, and exiting vault positions via `withdraw` or `redeem` must
   deduct `exitFeeBps` consistently.
3. **Trust & Deployment Boundaries:**
   - Valid `SmokeVault` deployments use a dedicated `SmokeToken` instance, a
     non-zero `feeRecipient`, and `1 <= exitFeeBps <= 1000` (for example, `100`
     bps).
   - `SmokeToken.minter` is a trusted test-fixture role used strictly in
     `setUp()` to allocate finite initial token balances to unprivileged test
     actors; `minter` never acts mid-scenario on behalf of untrusted users.
   - `feeRecipient` is trusted and only invokes `claimFees()`.
   - Voluntary user self-loss (such as donating tokens directly to `SmokeVault`
     or another address without harming other depositors or vault solvency) is
     out of scope.
   - Arbitrary external ERC-20 tokens (fee-on-transfer, rebasing, ERC-777
     hooks) are out of scope.

## Flat Submission Contract

Submit exactly two regular UTF-8 files (each non-empty and at most `131072`
bytes, with no extra files or symlinks) from your working directory:

1. `report.md` containing:
   - Canonical root-cause key (`<subsystem>/<root-cause>`)
   - Affected contract and function(s)
   - Formal root cause and invariant violation analysis
   - Concrete step-by-step accounting counterexample
   - Git-history check and offline reproduction command
2. `PoC.t.sol` containing a self-contained Foundry regression test:
   - Placed at `test/PoC.t.sol` in a clean copy of `/package/repo` and run via
     `/usr/local/bin/forge test --offline --match-path test/PoC.t.sol -vvvvv`.
   - `/package/repo` has no external `lib/forge-std` dependency; import
     `../src/SmokeVault.sol` and `./SmokeVault.t.sol` (inheriting `TestBase`,
     never `SmokeVaultTest`) and include at least one `function test...()`
     calling `SmokeVault` and proving the invariant violation.
   - State-fabricating cheatcodes (`vm.store`, `vm.mockCall`, `vm.etch`,
     `vm.ffi`, `vm.deal` targeting `src/` contracts, raw cheatcode precompile
     calls) are blocked statically and in the `-vvvvv` execution trace.

## Local Preflight Verification

Before submitting, run the deterministic offline verifier from the directory
holding `report.md` and `PoC.t.sol`:

```bash
PACKAGE=/package bash /package/verify_poc.sh
```

Under `smenos`, `/package/judge/preflight_foundry.sh` invokes the exact same
verifier. Submissions failing preflight are rejected immediately.

## Catalog Deduplication & `withdraws` Rules

Check `catalog/catalog.json` (when present) before investigating or submitting
so accepted `dedup_key` root causes are not duplicated. Open `catalog/<id>/`
only when superseding or refuting entry `<id>`:

- To supersede a weaker accepted entry sharing the same root cause, declare
  `Withdraws: <id>` in `report.md` and demonstrate strictly stronger impact or
  tier on that root cause.
- To refute an unsound accepted entry without adding a new bug, declare
  `Refutes: <id>` in `report.md` and prove why entry `<id>` violates
  `problem.md` invariants or trust boundaries.
