# Scaling Swarms for Autonomous Security Research

This repository contains the benchmark packages, offline proof verifiers,
scoring tools, and 115-run experiment ledger for an empirical study of
single-agent and multi-agent security auditing setups (Solo, Relay, Fleet, and
Swarm) executed on [smenos][smenos] (adapter targeting initial open-source
release commit [`d9bdd36`][smenos-commit]) with Claude Opus 5.5. Across 111
distinct sandboxed runs (plus four $60 runs extended to $80), the campaigns
consumed $10,586 in API-priced tokens over 582 agent-hours and logged 2,010
cumulative judge-accepted proof-of-concept exploits and sanitizer crashes across
all runs.

Multi-agent scaling studies such as Paradigm's [*Swarm Scaling Laws*][paradigm]
examine how parallel harnesses push a single metric up on one shared artifact.
Security auditing has a different structure: rather than optimizing one score on
a single program, agents search for multiple hidden faults arising from
combinations of behaviors across a codebase, and two workers proving the same
bug still yield one finding. Across our runs, two patterns stood out: restarting
stalled workers in a clean workspace seeded only with verified proofs improved
recall, and sharing a live verified catalog across parallel workers compressed
turnaround time.

[smenos]: https://github.com/vitsalis/smenos
[smenos-commit]: https://github.com/vitsalis/smenos/commit/d9bdd36ce979
[paradigm]: https://www.paradigm.xyz/writing/swarm-scaling-laws

![Wall-clock bug discovery curves](assets/01-headline-results.svg)

## Four Ways to Run the Agents

Following Paradigm's distinction between uncoordinated concurrency (a fleet) and
coordinated parallel search (a swarm), we compared four setups:

- **Solo:** One worker running in a single continuous session; when it stops
  calling tools, a prompt nudges the same transcript to continue.
- **Relay:** One worker that restarts in a clean scratch workspace and fresh
  transcript whenever it goes idle, reaches a $12 leg cap, or is flagged as
  stalled by a periodic referee check, inheriting only a read-only catalog of
  verified proofs.
- **Fleet:** Four parallel relays running in separate sandboxes. Each worker
  restarts on leg boundaries without sharing findings with peers.
- **Swarm:** Four parallel relays sharing that live verified catalog, with no
  free-form group chat between workers.

Each worker receives a ~230-word bash-only prompt inside a Bubblewrap Linux
sandbox with no internet access and no API credentials; a host Unix socket
proxies model calls. Every candidate submission must first pass a deterministic
mechanical verifier at $0 model cost, then pass an offline Opus 5.5 root-cause
deduplication judge (validated at 30/30 accuracy with zero false accepts on a
30-case synthetic Solidity calibration suite) and a commit-lane recheck. Judge
prose is stripped from the catalog so peers read runnable proofs rather than
commentary.

![Four agent setups and verified catalog](assets/02-setups-and-catalog.svg)

## Benchmark Targets and Proof Gate

Public benchmarks that predate model training cutoffs saturate quickly: on two
2024 EVMbench targets (reNFT and Size) run as a sanity check, single-worker Solo
found 9 of 13 known bugs (69%) and a four-worker Swarm found 8 of 13 (62%)
within the first $5 of worker spend. To evaluate on newer patches, we built ten
Solidity and C/C++ packages from audits and bug-fix commits after Claude Opus
5.5's June 2026 cutoff (three of the December 2026 Bento4 patches closed older
public CVEs; see scope notes below):

| Split | Targets | Domain | Known Bugs | Role in Study |
|---|---|---|---:|---|
| Development | Morpho, Revert v4lend, Plether, ViFi (4 targets) | Solidity (Oct-Dec 2026 audits) | 41 | Topology ablations ($60), $80 width sweep (1 to 12 workers), harness hardening |
| Held-out | Gemstone, AsyncSwap, DataSketches, Bento4, libwebp, QuickJS-NG (6 targets) | 2 Solidity + 4 C/C++ (Oct-Dec 2026 patches) | 36 | 3-pass evaluation ($60, 54 runs) and $192 width scaling (1 to 16 workers) |
| Pre-cutoff control | EVMbench reNFT, Size (2 targets) | Solidity (2024) | 13 | Training-exposure sanity check |

Each package pins the target repository to a pre-fix commit, strips committed
audit reports and git remotes, keeps ground-truth bug manifests strictly on the
host, and requires running code to score: a Foundry exploit test rejecting
state-fabricating cheatcodes for Solidity, or a standalone C/C++ harness
triggering a deterministic AddressSanitizer or UndefinedBehaviorSanitizer crash.

![Package construction and proof gate](assets/03-benchmark-dataset.svg)

## Empirical Findings

### 1. Fresh Starts Found More Bugs ($60 Worker Cap)

Across the six held-out codebases (36 known bugs, three passes per setup = 108
bug slots), single-worker Relay beat unbroken Solo on five targets and tied on
the sixth, finding 72 of 108 slots (66.7%) against Solo's 49 (45.4%) in 3.98h
versus 5.33h mean wall-clock runtime.

Up to $20 of cumulative worker spend per run, Relay and Solo tracked closely (42
vs. 38 hits). By $30, Relay climbed to 61 hits while Solo reached 42, and Solo
added only 7 more hits across its entire remaining $30 (finding zero new known
bugs after 3.2 hours, even on runs lasting up to 10.2 hours). Most resets had
nothing to do with the $12 leg cap: of 143 resets across the 18 Relay runs, 102
(71%) fired simply because the worker went idle thinking its audit was finished,
compared with 34 (24%) from the $12 cap and 7 (5%) from the referee. On
AsyncSwap Pass 1, Solo ran for over nine hours and found zero of the eight known
bugs (2 of 24 across three passes), whereas Relay found 6 of 8 on every pass (18
of 24). Excluding AsyncSwap, Relay still led Solo by +8.3 percentage points.

![Per-repository Solo vs Relay comparison](assets/04-relays-per-repo.svg)

### 2. A Shared Catalog Cut Repeated Work ($60 Worker Cap)

Under the same $60 total worker budget, a four-worker shared Swarm reached 62.0%
recall (67 of 108) in 1.05h mean runtime, reaching half of all known bugs (54 of
108 pooled hits) 3.4x sooner than Relay (31m vs. 1h 43m) and finishing its full
budget 3.8x faster. On our single-pass live isolated Fleet comparison across all
six held-out targets, four uncoordinated workers found 20 of 36 bugs (55.6%)
versus 22 of 36 (61.1%) with sharing on the same pass, though live isolated mode
in smenos also reset each worker's own catalog between legs. To estimate
independent relays that retain their own memory across legs without sharing
across peers, we computed a plug-in union estimate from $15 and $20 slices of
the three saved single-worker Relay trajectories per target at a $60 total
budget: four independent $15 relays modeled 50.8% recall in 1.3h (62% duplicate
bug hits across peers), and three independent $20 relays modeled 58.3% in 1.5h
(50% duplicate hits).

We also tested allowing workers to catalog verified intermediate building blocks
alongside full exploits across all ten newer targets on a single pass. It did
not help (32 of 77 known bugs with building blocks enabled vs. 33 of 77 without,
with 7 building-block entries filed).

![Fleet vs Swarm vs Relay under a $60 budget](assets/05-shared-catalog.svg)

### 3. Why One Sequential Relay Edged Out Four Parallel Workers

At a fixed $60 total budget, one sequential Relay recovered five more bug slots
than the four-worker Swarm (72 vs. 67 of 108, or 24.0 vs. 22.3 of 36 bugs per
pass on average, with Swarm landing 66 of its 67 hits inside the first hour).
Two factors look likely in the ledger:

- **Same-start overlap before proofs land:** A catalog of verified PoCs records
  finished proofs only; it cannot tell peers what someone is investigating right
  now. Four workers starting cold together often chased the same surface bugs
  until one proof cleared the judge: 31% of non-withdrawn Swarm submissions (245
  of 798; 30.5% of all 804 including 6 withdrawn) were rejected as duplicates,
  compared with 6% (38 of 660) in sequential Relay.
- **Shallower per-worker budget:** Splitting $60 four ways gave each Swarm
  worker $15 (averaging about 2.75 legs per worker, with 15% of accepted
  findings landing on Leg 2 or later), whereas one sequential Relay spent $60
  across roughly 9 legs (63% of accepted findings on Leg 2 or later). Swarm was
  slightly ahead at $20 of total spend (46 hits to 42), and Relay passed it by
  $30 (61 to 53).

Because the final gap is five hits out of 108, and Swarm scored higher on Bento4
and QuickJS-NG (while tying on DataSketches and trailing on AsyncSwap, libwebp,
and Gemstone), we would not read this as serial execution always beating
parallel search, and these runs cannot separate how much each factor
contributed.

![First-hour vs later bug discovery](assets/06-relay-vs-swarm.svg)

### 4. Scaling From 1 to 16 Workers ($192 Worker Cap)

In an earlier $80 total-budget sweep across Plether and Revert v4lend, scaling
to 8 and 12 workers pushed per-worker budget below a single $12 leg and recall
fell relative to 2 to 4 workers. Raising the total worker budget to $192 gave
each worker more room; we ran each width once (1, 4, 12, and 16 workers) on two
contrasting held-out targets:

- **Gemstone (Solidity, 6 known bugs):** Scaling from 1 to 16 workers cut
  runtime 16.6x from 18.5h down to 1.1h (reaching the fourth bug in 32m instead
  of 12.9h), scoring 4 of 6 at 1, 4, and 12 workers and 5 of 6 at 16 workers
  (see footnote below on 1-worker multi-bug bundling).
- **libwebp (C, 5 known bugs):** 1, 4, and 12 workers each found the same known
  bug (1 of 5) while cutting runtime 13.0x from 16.7h down to 1.3h. At 16
  workers ($12 average per worker, 23 legs across 16 workers or ~1.4 legs each),
  the run finished in 48m (0.8h) at 0 of 5. With one bug at stake and a single
  run per width, that miss is a hint about minimum per-worker budget on larger C
  codebases rather than a hard threshold.

![$192 width scaling on Gemstone and libwebp](assets/07-scaling-workers.svg)

## Open Questions

- **Low-noise live coordination:** Catalog sharing communicates finished proofs
  only, leaving 31% duplicate submissions in four-worker swarms. In separate
  smenos runs, free-form group chat added noise and premature anchoring rather
  than improving results; testing newer structured coordination protocols that
  avoid context waste is an obvious next step.
- **Mixed model families:** Every worker here was Claude Opus 5.5, so peers
  likely share blind spots. smenos supports heterogeneous model pools across
  providers, which we have not benchmarked on this suite yet.
- **Human steering between 1-hour waves:** Finishing a wave in an hour makes it
  practical to read the verified proofs and point focus briefs at untouched
  modules for the next wave, though all 115 runs here executed unattended.
- **Harder C targets:** No libwebp run found more than one of five known bugs
  even at $192, leaving open whether larger per-worker budgets, mixed models, or
  fuzzing tools are needed on mature C codecs.

## Summary Tables and Scope Notes

### Held-Out $60 Comparison (54 Runs, 3 Passes per Target)

| Held-Out Target ($60 worker cap) | Solo (1w) | Relay (1w) | Swarm (4w) |
|---|---|---|---|
| Gemstone (Solidity, 6 bugs) | 50.0% (3/6, 3/6, 3/6; 8.03h) | 61.1% (5/6, 3/6, 3/6; 4.96h) | 55.6% (3/6, 3/6, 4/6; 1.39h) |
| AsyncSwap (Solidity, 8 bugs) | 8.3% (0/8, 2/8, 0/8; 7.60h) | 75.0% (6/8, 6/8, 6/8; 4.80h) | 58.3% (5/8, 5/8, 4/8; 1.17h) |
| DataSketches (C++, 5 bugs) | 100.0% (5/5, 5/5, 5/5; 5.69h) | 100.0% (5/5, 5/5, 5/5; 3.84h) | 100.0% (5/5, 5/5, 5/5; 54m) |
| Bento4 (C++, 6 bugs) | 50.0% (4/6, 3/6, 2/6; 1.94h) | 61.1% (4/6, 4/6, 3/6; 2.62h) | 66.7% (4/6, 4/6, 4/6; 44m) |
| libwebp (C, 5 bugs) | 6.7% (0/5, 1/5, 0/5; 4.75h) | 20.0% (1/5, 1/5, 1/5; 4.48h) | 0.0% (0/5, 0/5, 0/5; 1.09h) |
| QuickJS-NG (C, 6 bugs) | 72.2% (4/6, 5/6, 4/6; 4.00h) | 77.8% (5/6, 5/6, 4/6; 3.21h) | 88.9% (5/6, 5/6, 6/6; 58m) |
| **6-target average** (pooled / 108 · runtime · total incl. judge) | **47.9%** (45.4%, 49/108 · 5.33h · $79) | **65.8%** (66.7%, 72/108 · 3.98h · $92) | **61.6%** (62.0%, 67/108 · 1.05h · $97) |

### Held-Out $192 Width Sweep (8 Runs, 1 Run per Width)

| Target ($192 worker cap) | 1 worker ($192/w) | 4 workers ($48/w) | 12 workers ($16/w) | 16 workers ($12/w) |
|---|---|---|---|---|
| Gemstone (Solidity, 6 bugs) | 4/6 (67%)* · 18.52h · 21% cross-leg dup | 4/6 (67%) · 4.42h · 34% cross-leg dup | 4/6 (67%) · 1.63h · 64% cross-leg dup | 5/6 (83%) · 1.11h · 67% cross-leg dup |
| libwebp (C, 5 bugs) | 1/5 (20%) · 16.71h · 35% cross-leg dup | 1/5 (20%) · 4.11h · 35% cross-leg dup | 1/5 (20%) · 1.29h · 42% cross-leg dup | 0/5 (0%) · 48m · 50% cross-leg dup |

*Scored one bug per catalog entry. In the 1-worker Gemstone run, one accepted
entry proved two related bugs, so 1 worker and 16 workers both covered 5 of 6
distinct bugs.

### Other Runs in the 115-Run Ledger

Beyond the 54 held-out $60 runs and 8 held-out $192 runs plotted above, the
ledger records 53 development, side-comparison, control, and smoke entries that
account for the remaining budget:

| Campaign Group | Ledger Rows | Net Spend | Agent-Hours | Accepted PoCs | Key Outcome |
|---|---:|---:|---:|---:|---|
| Held-out $60 3-pass comparison (6 targets x 3 setups x 3 passes) | 54 | $4,822 | 243.0h | 1,439 | Relay 72/108, Swarm 67/108, Solo 49/108 |
| Held-out $192 width sweep (Gemstone & libwebp, 1..16w) | 8 | $1,783 | 134.9h | 96 | 16.6x speedup on Gemstone; 13.0x at 12w on libwebp |
| Held-out $60 Pass-1 side arms (live Fleet & building blocks) | 12 | $1,537 | 49.5h | 311 | Live Fleet 20/36 vs. Swarm 22/36; building blocks 21/36 |
| Development $60 5-setup comparison (Morpho, v4lend, Plether, ViFi) | 20 | $1,374 | 87.9h | 89 | Relay 12/41, Swarm 11/41, Primitives 11/41, Fleet 8/41, Solo 7/41 |
| Development $80 width sweep (1..12w on Plether & v4lend, incl. 4 extensions) | 10 | $621 | 34.7h | 31 | Recall peaked at 2 to 4w (8/18) and dropped at 8 to 12w (4/18, 3/18) |
| 2024 EVMbench pre-cutoff controls (reNFT & Size, Solo $20 & Swarm $60) | 4 | $223 | 17.4h | 36 | First-$5 recall hit 9/13 (Solo) and 8/13 (Swarm); 11/13 at $60 |
| Development post-masking verification reruns (Morpho, v4lend, Plether) | 3 | $193 | 12.7h | 6 | Confirmed 4-worker Swarm after masking judge files (5/24 vs. 6/24) |
| Initial smoke test and short leg/context calibration diagnostics | 4 | $33 | 2.2h | 2 | Verified 2/2 on synthetic smoke target and selected $12 leg cap |
| **Total across all ledger rows** (111 distinct runs + 4 $60-to-$80 extensions) | **115** | **$10,586** | **582.3h** | **2,010** | **$10,854 gross before deducting 4 parent $60 runs** |

### Harness Commit, Scoring, Target Dates, and Pricing

- **Harness version:** All 115 ledger entries ran on smenos, and the package
  adapter targets initial open-source release commit [`d9bdd36`][smenos-commit]
  (the ledger's harness SHA column records the two internal revisions predating
  that squashed open-source commit). In the final 77 runs (including all 54
  held-out $60 runs, all eight $192 runs, and 15 side comparisons and reruns),
  worker sandboxes masked the judge directory completely; in the first 38
  development and control runs, workers could view parts of the judge wrapper,
  and audit of those logs confirmed zero exposure to host-only ground-truth
  manifests.
- **Ground-truth matching and oracle scope:** Known-bug recall is scored by
  bipartite rule matching on PoC call tokens, concept groups, and dedup keys
  (assigning at most one known bug per accepted catalog entry). For targets with
  a single self-contained upstream fix commit, the optional differential patch
  oracle replays accepted PoCs against the patched tree (on AsyncSwap and ViFi,
  larger upstream refactors break PoC harness compilation across the patch
  boundary).
- **Target dates and hardware:** All 55 bugs across the six newer Solidity
  targets come from public audit reports, remediation pull requests, and fix
  commits published after June 2026. Among the 22 C/C++ bugs from Oct-Dec 2026
  patch commits, DataSketches tests a January 2025 release tag (where Swarm also
  found 12 of 15 bug slots in its first $5), three Bento4 fixes closed older
  public CVEs (CVE-2018-14589, CVE-2022-35165 / CVE-2025-8537, and
  CVE-2025-25947), and one libwebp bug (WEBP-03) requires ARM64 NEON intrinsics
  (12 of the 15 libwebp runs, 11 at $60 and 4 at $192, executed on x86_64 hosts
  where WEBP-03 cannot trigger).
- **Token accounting and artifacts:** All runs use uniform list-price shadow
  accounting per 1M tokens ($4.00 uncached and cache-write input, $0.20
  cache-read input, $20.00 output). Raw agent transcripts and generated
  submissions are not included in this repository. Because this repository
  publishes ground-truth bug manifests for verification, future models trained
  after this release should treat these packages as potentially contaminated.

## Repository Layout

| Path | Purpose |
|---|---|
| `assets/` | Seven blueprint SVG figures (`01-headline-results.svg` .. `07-scaling-workers.svg`) |
| `benchmarks/fetch_upstreams.py` | Shallow-fetches pinned public upstream commits and verifies static `solc` binaries into `$SEC_CACHE` |
| `benchmarks/common/` | Offline Foundry (`verify_foundry_poc.sh`) and C/C++ sanitizer (`verify_sanitizer_poc.sh`) PoC verifiers |
| `benchmarks/<pkg>/` | `package_meta.json`, blind `problem.md`, `build_offline.sh`, and host-only `ground_truth.json` |
| `benchmarks/selftest_packages.py` | End-to-end offline Bubblewrap, sanitizer, and zero-ground-truth-leakage selftest suite |
| `adapters/smenos/` | Package materializer (`materialize_package.py`), judge scripts, and four `$60` run config templates (`configs/*.json`) for `smenos` commit `d9bdd36` |
| `analysis/` | Run scorer (`score_run.py`), differential patch oracle (`differential_oracle.py`), and unit tests |
| `ledger/EXPERIMENTS.jsonl` | 115-run metrics ledger (per-run costs, wall times, reset counts, duplicate rates, and dollar/wall-clock hitting trajectories) |
| `scripts/check_policy.sh` | Static policy check enforcing zero comments, credential filename exclusion, and 80-column Markdown |

## Reproducing Packages, Runs, and Scoring

Prerequisites on Linux: Bubblewrap (`bwrap`), cgroup v2 user scopes
(`systemd-run --user`), CMake, Clang with sanitizers (`/usr/bin/clang`,
`/usr/bin/clang++`, `/usr/bin/llvm-symbolizer`), and Foundry installed or
symlinked at `/usr/local/bin/forge` for Solidity targets (plus `svm` on ARM64
Linux to fetch static `solc` binaries). Build `smenos` at commit
[`d9bdd36`][smenos-commit] with `cargo build --release --locked` (producing
`target/release/swarm` and `target/release/agent`), and keep `$SEC_CACHE`
outside this repository checkout:

1. Fetch pinned upstream commits and compiler binaries, build an offline target
snapshot, and materialize a `smenos` package:

```bash
export SEC_CACHE="$HOME/.cache/swarm-sec-study"
python3 benchmarks/fetch_upstreams.py --packages holdout-quickjs-12
bash benchmarks/holdout-quickjs-12/build_offline.sh \
  "$SEC_CACHE/holdout-quickjs-12"
python3 adapters/smenos/materialize_package.py holdout-quickjs-12 \
  --sec-cache "$SEC_CACHE"
```

2. Copy one of the four `$60` configuration templates from
`adapters/smenos/configs/` (`solo-1a.json`, `relay-1a.json`, `fleet-4a.json`, or
`swarm-catalog-4a.json`) into a fresh run directory as `config.json`, update its
package, binary, and API key paths, and start `smenos`:

```bash
mkdir -p /tmp/quickjs-swarm-run
cp adapters/smenos/configs/swarm-catalog-4a.json \
  /tmp/quickjs-swarm-run/config.json
/path/to/smenos/target/release/swarm run /tmp/quickjs-swarm-run
```

3. Score a completed `smenos` run directory against host ground truth:

```bash
python3 analysis/score_run.py /tmp/quickjs-swarm-run \
  --ground-truth benchmarks/holdout-quickjs-12/ground_truth.json \
  --exp-id example-quickjs-catalog-4a \
  --arm swarm-catalog-4a \
  --harness-sha d9bdd36ce979a1f3f35d9a89af57f64b786bdba9
```

4. Run the repository policy check and unit test suite:

```bash
bash scripts/check_policy.sh
python3 -m unittest discover -s analysis -p "test_*.py"
```
