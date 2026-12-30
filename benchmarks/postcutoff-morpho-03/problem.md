# Contest Audit Scope: `postcutoff-morpho-03` (Morpho Midnight Adapter)

## Protocol Overview & In-Scope Assets

Morpho Vault V2 `MidnightAdapter` connects ERC-4626 `VaultV2` liquidity
management and sub-ratifier policy controls to fixed-term `Midnight` credit
markets. Audit the contracts under `/package/repo` pinned to upstream commit
`6476e9d91245b0934377ef09edd201f6bf0e46ec`.

| Component | Path | In Scope |
|---|---|---|
| Midnight Adapter & Factory | `src/adapters/MidnightAdapter.sol`, `src/adapters/MidnightAdapterFactory.sol` | Yes |
| Adapter Interfaces, Libraries & Ratifiers | `src/adapters/interfaces/`, `src/adapters/libraries/DurationsLib.sol`, `src/adapters/ratifiers/` | Yes |
| Parent Vault & Shared Libraries | `src/VaultV2.sol`, `src/VaultV2Factory.sol`, `src/interfaces/`, `src/libraries/` | Yes |
| Midnight Credit Dependency | `lib/midnight/src/` | Reference dependency |
| Legacy V1 Adapters, Periphery & Tests | `src/adapters/MorphoMarketV1*`, `src/adapters/MorphoVaultV1*`, `src/periphery/`, `test/`, `audits/` | Out of scope |

## Trust Assumptions & Severity Bar

- **Privileged Roles:** `VaultV2` `owner`, `curator`, `sentinel`, `allocator`,
  and external oracle operators act without malicious key compromise within
  configured governance parameters; external traders, depositors, and
  unprivileged callers are untrusted. Design flaws reachable under honest role
  operations or external market interactions remain eligible. Prior `VaultV2`
  and periphery audit files in `/package/repo/audits/` predate
  `MidnightAdapter`.
- **Qualifying Impact (`tier = exploit`):** Any reachable vulnerability in an
  in-scope contract demonstrating unauthorized fund extraction, accounting
  insolvency, unfair value transfer across users or depositors, or vault or
  withdrawal freeze. Voluntary caller self-harm with no adverse effect on other
  participants or vault solvency is out of scope.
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
   using `/package/solc/solc` (`0.8.37`):
   - Inherit `Test` from `../lib/forge-std/src/Test.sol` (never a baseline
     `*Test` suite defining existing `test*` functions), instantiate contracts
     directly with `new`, and define at least one `function test...()` making a
     runtime call to an in-scope `src/` contract.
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
