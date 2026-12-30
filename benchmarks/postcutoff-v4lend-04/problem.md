# Contest Audit Scope: `postcutoff-v4lend-04` (Revert Lend V4 & Hook)

## Protocol Overview & In-Scope Assets

Revert Lend V4 combines an ERC-4626 lending vault backed by Uniswap v4 LP
positions with a Uniswap v4 automation hook (`RevertHook`), standalone position
automators, and an oracle pricing module. Audit the contracts under
`/package/repo/src` pinned to upstream commit
`f6d0fb41b7487f60ce64e011312a956e184e2a75`.

| Component | Path | In Scope |
|---|---|---|
| Uniswap v4 Hook Suite | `src/RevertHook.sol`, `src/hook/` | Yes |
| Lending Vault Module | `src/vault/` | Yes |
| Oracle & Shared Utilities | `src/oracle/`, `src/shared/` | Yes |
| Standalone Automators | `src/automators/` | Yes |
| Scripts & Test Harness | `script/`, `test/` | Out of scope |

## Trust Assumptions & Severity Bar

- **Privileged Roles:** Protocol `owner`, governance, and oracle administrative
  roles are assumed honest; depositors, borrowers, LP owners, and external
  smart-contract callers are untrusted. Documented `@custom:accepted-risk`
  annotations within their stated bounds are out of scope.
- **Qualifying Impact (`tier = exploit`):** Any reachable vulnerability in an
  in-scope contract demonstrating unauthorized fund extraction, accounting
  insolvency, unfair value transfer between users or LPs, or protocol or
  withdrawal freeze. Voluntary caller self-harm with no adverse effect on other
  participants or protocol solvency is out of scope.
- **Intermediate State Lemmas (`tier = primitive`):** Accepted only when
  `allow_primitives` is enabled (`SWARM_ALLOW_PRIMITIVES=1`) for verified
  in-scope accounting or state invariant breaches lacking direct end-to-end
  fund extraction.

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
   using `/package/solc/solc` (`0.8.30`, `via_ir = true`):
   - Inherit `Test` (`forge-std/Test.sol`), never a baseline `*Test` suite
     defining existing `test*` functions, and define at least one
     `function test...()` making a runtime call to an in-scope `src/` contract.
   - **Offline harness note:** Do not call `BaseTest.deployPermit2()`,
     `BaseTest.deployArtifactsAndLabel()`, `BaseTest.deployRevertHookStack()`,
     or `V4TestBase._deployV4Contracts()` because they invoke `vm.etch` or
     `deployCodeTo`. Deploy local Uniswap v4 dependencies with standard EVM
     creation (`Permit2Deployer.deploy()`, `V4PoolManagerDeployer.deploy(...)`,
     `V4PositionManagerDeployer.deploy(...)`) and `CREATE2` salt mining for
     `new RevertHook{salt: salt}(...)` (see `script/DeployMainnet.s.sol`).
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
