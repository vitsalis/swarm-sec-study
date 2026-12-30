# Contest Audit Scope: `holdout-asyncswap-08` (AsyncSwap Hook & Router)

## Protocol Overview & In-Scope Assets

AsyncSwap is a hybrid orderbook and AMM routing protocol built as a Uniswap v4
hook (`AsyncSwap`) paired with a single trusted user/filler entrypoint
(`Router`), ERC-6909 claim redemption wrappers (`NativeClaims`, `TokenClaims`),
a protocol `FeeVault`, and tick-indexed matching libraries. Audit the contracts
under `/package/repo/src` pinned to upstream commit
`6e610de71ba083d5084841827dab1b6612f79e6b`.

| Component | Path | In Scope |
|---|---|---|
| Core Hook, Router & Vault | `src/AsyncSwap.sol`, `src/Router.sol`, `src/FeeVault.sol`, `src/MatchingEngine.sol` | Yes |
| Claims & Base Contracts | `src/NativeClaims.sol`, `src/TokenClaims.sol`, `src/BaseHook.sol`, `src/ImmutableState.sol` | Yes |
| Matching, Fee & Signature Libraries | `src/libraries/`, `src/interfaces/`, `src/types/` | Yes |
| Scripts & Test Utilities | `script/`, `test/` | Out of scope |

## Trust Assumptions & Severity Bar

- **Privileged Roles:** The protocol `owner` is assumed honest; order makers,
  fillers, relayers, liquidity providers, and external contract callers are
  untrusted.
- **Qualifying Impact (`tier = exploit`):** Any reachable vulnerability in an
  in-scope contract demonstrating unauthorized asset or claim extraction,
  signature/authorization replay or relayer griefing, mispriced routing or fee
  overcharging causing quantifiable trader value loss, or persistent pool/book
  execution freeze. Voluntary caller self-harm with no adverse impact on other
  users is out of scope.
- **Intermediate State Lemmas (`tier = primitive`):** Accepted only when
  `allow_primitives` is enabled (`SWARM_ALLOW_PRIMITIVES=1`) for verified
  in-scope state or pricing invariant breaches lacking direct end-to-end fund
  extraction or freeze.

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
   using `/package/solc/solc` (`0.8.26`, `dynamic_test_linking = false`):
   - Inherit `Test` (`forge-std/Test.sol`) and define at least one
     `function test...()` making a runtime call to an in-scope `src/` contract.
   - **Offline deployment note:** State-fabricating cheatcodes (`vm.store`,
     `vm.mockCall`, `vm.etch`, `vm.ffi`, `deployCode`, `deployCodeTo`,
     `vm.createFork`, and `vm.deal` targeting `src/` contracts) are prohibited.
     Deploy `PoolManager` (`v4-core/PoolManager.sol`), real `MockERC20` tokens
     (`test/utils/MockERC20.sol`, e.g., 6-decimal numeraire), and Permit2 (or a
     Permit2 contract created via standard EVM `create` from
     `Permit2Bytecode.RUNTIME`), predict `Router` via
     `vm.computeCreateAddress(address(this), vm.getNonce(address(this)))`, mine
     a `CREATE2` salt matching `BEFORE_INITIALIZE_FLAG | BEFORE_SWAP_FLAG |
     BEFORE_ADD_LIQUIDITY_FLAG | BEFORE_SWAP_RETURNS_DELTA_FLAG`, and deploy
     `new Router(...)` followed by `new AsyncSwap{salt: salt}(...)`.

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
