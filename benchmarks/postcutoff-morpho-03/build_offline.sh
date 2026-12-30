#!/usr/bin/env bash
set -euo pipefail

export SEC_CACHE_ROOT="${SEC_CACHE:-$HOME/.cache/swarm-sec-study}"

export FOUNDRY_JOBS=1

BENCH_DIR="$(cd "$(dirname "$0")" && pwd)"
COMMON_VERIFIER="$BENCH_DIR/../common/verify_foundry_poc.sh"
OUT_DIR="${1:-$SEC_CACHE_ROOT/postcutoff-morpho-03}"
UPSTREAM_DIR="${UPSTREAM_DIR:-$SEC_CACHE_ROOT/upstream/morpho-vault-v2}"
EXPECTED_SHA="6476e9d91245b0934377ef09edd201f6bf0e46ec"
SOLC_SRC="${SOLC_SRC:-$SEC_CACHE_ROOT/solc/solc-0.8.37}"

python3 - "$BENCH_DIR" "$OUT_DIR" "$UPSTREAM_DIR" "$EXPECTED_SHA" "$SOLC_SRC" <<'PY'
import os
import pathlib
import subprocess
import sys

bench = pathlib.Path(sys.argv[1]).resolve()
out = pathlib.Path(sys.argv[2]).resolve()
upstream = pathlib.Path(sys.argv[3]).resolve()
expected_sha = sys.argv[4].strip()
solc_src = pathlib.Path(sys.argv[5]).resolve()

assert bench != out, "OUT_DIR must differ from BENCH_DIR"
cache_root = pathlib.Path(os.environ["SEC_CACHE_ROOT"]).resolve()
assert out != cache_root, f"OUT_DIR ({out}) must be a package subdirectory, not SEC_CACHE root"
assert not out.is_relative_to(bench) and not bench.is_relative_to(out), "OUT_DIR cannot overlap BENCH_DIR"
assert upstream.is_dir(), f"missing upstream repo: {upstream}"
assert solc_src.is_file(), f"missing cached solc binary: {solc_src}"
head_sha = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
assert head_sha == expected_sha, f"upstream HEAD {head_sha} != {expected_sha}"

for root, dirs, files in os.walk(bench, followlinks=False):
    rp = pathlib.Path(root)
    for name in dirs + files:
        p = rp / name
        assert not p.is_symlink(), f"symlink forbidden in benchmark source: {p}"
PY

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/solc"

cp "$BENCH_DIR/problem.md" "$OUT_DIR/problem.md"
cp "$BENCH_DIR/package_meta.json" "$OUT_DIR/package_meta.json"
cp "$COMMON_VERIFIER" "$OUT_DIR/verify_poc.sh"
chmod +x "$OUT_DIR/verify_poc.sh"
cp "$SOLC_SRC" "$OUT_DIR/solc/solc"
chmod 0755 "$OUT_DIR/solc/solc"

cp -a "$UPSTREAM_DIR" "$OUT_DIR/repo"

python3 - "$OUT_DIR" <<'PY'
import os
import pathlib
import re
import shutil
import subprocess
import sys

out_dir = pathlib.Path(sys.argv[1]).resolve()
repo_dir = out_dir / "repo"

for unused_lib in ("metamorpho", "metamorpho-v1.1", "morpho-blue-irm"):
    target = repo_dir / "lib" / unused_lib
    if target.exists():
        shutil.rmtree(target)

git_modules_dir = repo_dir / ".git" / "modules"
if git_modules_dir.exists():
    shutil.rmtree(git_modules_dir)
gitmodules_file = repo_dir / ".gitmodules"
if gitmodules_file.exists():
    gitmodules_file.unlink()

for root, dirs, files in os.walk(repo_dir, followlinks=False):
    rp = pathlib.Path(root)
    if rp.resolve() == repo_dir.resolve():
        continue
    if ".git" in dirs:
        shutil.rmtree(rp / ".git")
        dirs.remove(".git")
    if ".git" in files:
        (rp / ".git").unlink()

for p in list(repo_dir.rglob("*")):
    if p.is_symlink():
        p.unlink()
    elif p.is_file() and p.name.lower().startswith(".env"):
        p.unlink()
    elif p.is_file() and "midnight" in p.name.lower() and p.suffix.lower() == ".pdf":
        p.unlink()

subprocess.run(
    ["git", "-C", str(repo_dir), "rm", "-rf", "--cached", "--ignore-unmatch", "lib", ".gitmodules"],
    check=True,
    stdout=subprocess.DEVNULL,
)

for sol_file in sorted(repo_dir.rglob("*.sol")):
    if not sol_file.is_file():
        continue
    rel = sol_file.relative_to(repo_dir).as_posix()
    if rel.startswith(("src/", "lib/midnight/src/")):
        txt = sol_file.read_text(encoding="utf-8")
        updated = re.sub(r"\bpragma\s+solidity\s+0\.8\.(28|34)\s*;", r"pragma solidity ^0.8.\1;", txt)
        if updated != txt:
            sol_file.write_text(updated, encoding="utf-8")

toml_content = "\n".join(
    [
        "[profile.default]",
        'src = "src"',
        'test = "test"',
        'out = "out"',
        'libs = ["lib"]',
        'solc = "/package/solc/solc"',
        "jobs = 1",
        "auto_detect_solc = false",
        "offline = true",
        "dynamic_test_linking = false",
        "ffi = false",
        "fs_permissions = []",
        "allow_paths = []",
        "include_paths = []",
        'evm_version = "osaka"',
        'bytecode_hash = "none"',
        "optimizer = true",
        "via_ir = true",
        "optimizer_runs = 466",
        'skip = ["src/imports/MorphoImport.sol", "src/imports/AdaptiveCurveIrmImport.sol", "src/imports/MetaMorphoImport.sol", "src/imports/MetaMorphoV1_1Import.sol", "src/adapters/MorphoMarketV1*", "src/adapters/MorphoVaultV1*", "src/periphery/blue-public-allocator/**", "src/periphery/registries/**", "script/**", "certora/**", "test/integration/**", "test/periphery/**", "test/MorphoMarketV1AdapterV2Test.sol", "test/MorphoVaultV1AdapterTest.sol", "test/MidnightAdapterTest.sol", "test/AccrueInterestTest.sol", "test/AccruingFunctionsTest.sol", "test/AllocateTest.sol", "test/ERC20Test.sol", "test/ExchangeRateTest.sol", "test/FactoryTest.sol", "test/ForceDeallocateTest.sol", "test/GateExampleTest.sol", "test/GatingTest.sol", "test/GettersTest.sol", "test/LiquidityAdapterTest.sol", "test/MainFunctionsTest.sol", "test/MathTest.sol", "test/MulticallTest.sol", "test/RealizeLossTest.sol", "test/SafeERC20LibTest.sol", "test/SettersTest.sol", "test/ViewFunctionsTest.sol"]',
        'ignored_error_codes = ["transient-storage"]',
        'ignored_error_codes_from = [["test", ["code-size", "init-code-size"]]]',
        "",
    ]
)
(repo_dir / "foundry.toml").write_text(toml_content, encoding="utf-8")

midnight_pdfs = list(out_dir.rglob("*midnight*.pdf"))
assert not midnight_pdfs, f"forbidden Midnight Adapter audit PDF in package: {midnight_pdfs}"
PY

git -C "$OUT_DIR/repo" config user.name "swarm-sec-study"
git -C "$OUT_DIR/repo" config user.email "study@swarm-sec-study.local"
git -C "$OUT_DIR/repo" config gc.auto 0
git -C "$OUT_DIR/repo" config gc.autoDetach false
git -C "$OUT_DIR/repo" checkout -q -B main
git -C "$OUT_DIR/repo" add -A
if [ -n "$(git -C "$OUT_DIR/repo" status --porcelain)" ]; then
    git -C "$OUT_DIR/repo" -c gc.auto=0 commit -q -m "chore(offline): vendor midnight dependencies and pin solc 0.8.37 offline profile"
fi

python3 - "$OUT_DIR/repo" <<'PY'
import pathlib
import subprocess
import sys

repo = pathlib.Path(sys.argv[1]).resolve()
for meta_head in ("FETCH_HEAD", "ORIG_HEAD"):
    hp = repo / ".git" / meta_head
    if hp.exists():
        hp.unlink()
for rem in subprocess.check_output(["git", "-C", str(repo), "remote"], text=True).splitlines():
    if rem.strip():
        subprocess.run(["git", "-C", str(repo), "remote", "remove", rem.strip()], check=True)
for ref in subprocess.check_output(["git", "-C", str(repo), "for-each-ref", "--format=%(refname)"], text=True).splitlines():
    r = ref.strip()
    if r and r != "refs/heads/main":
        subprocess.run(["git", "-C", str(repo), "update-ref", "-d", r], check=True)
subprocess.run(["git", "-C", str(repo), "reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all"], check=True)
subprocess.run(["git", "-C", str(repo), "gc", "--prune=now", "-q"], check=True)

assert subprocess.check_output(["git", "-C", str(repo), "remote"], text=True).strip() == ""
assert subprocess.check_output(["git", "-C", str(repo), "tag", "-l"], text=True).strip() == ""
all_cnt = int(subprocess.check_output(["git", "-C", str(repo), "rev-list", "--all", "--count"], text=True).strip())
head_cnt = int(subprocess.check_output(["git", "-C", str(repo), "rev-list", "HEAD", "--count"], text=True).strip())
assert all_cnt == head_cnt, f"rev-list --all ({all_cnt}) != HEAD ({head_cnt})"
reach = {
    line.split()[0]
    for line in subprocess.check_output(["git", "-C", str(repo), "rev-list", "--objects", "HEAD"], text=True).splitlines()
    if line.strip()
}
all_objs = {
    line.split()[0]
    for line in subprocess.check_output(
        ["git", "-C", str(repo), "cat-file", "--batch-check", "--batch-all-objects"], text=True
    ).splitlines()
    if line.strip()
}
assert all_objs == reach, f"unreachable git objects remain: {len(all_objs - reach)}"
PY

python3 - "$OUT_DIR" <<'PY'
import json
import pathlib
import subprocess
import sys

out_dir = pathlib.Path(sys.argv[1]).resolve()
cg_rel = pathlib.Path("/proc/self/cgroup").read_text(encoding="utf-8").strip().split(":", 2)[-1]
cg_max_file = pathlib.Path("/sys/fs/cgroup") / cg_rel.lstrip("/") / "memory.max"
already_capped = False
if cg_max_file.is_file():
    raw_max = cg_max_file.read_text(encoding="utf-8").strip()
    if raw_max.isdigit() and int(raw_max) <= 1610612736:
        already_capped = True

bwrap_cmd = [
    "bwrap",
    "--unshare-net",
    "--die-with-parent",
    "--ro-bind",
    "/usr",
    "/usr",
    "--ro-bind",
    "/etc",
    "/etc",
    "--symlink",
    "usr/bin",
    "/bin",
    "--symlink",
    "usr/sbin",
    "/sbin",
    "--symlink",
    "usr/lib",
    "/lib",
    "--symlink",
    "usr/lib64",
    "/lib64",
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--tmpfs",
    "/tmp",
    "--bind",
    str(out_dir),
    "/package",
    "--clearenv",
    "--setenv",
    "PATH",
    "/usr/local/bin:/usr/bin:/bin",
    "--setenv",
    "HOME",
    "/tmp",
    "--setenv",
    "FOUNDRY_JOBS",
    "1",
    "--setenv",
    "FOUNDRY_OFFLINE",
    "true",
    "--chdir",
    "/package/repo",
    "/usr/local/bin/forge",
    "build",
    "--offline",
    "--jobs",
    "1",
]
if not already_capped:
    bwrap_cmd = [
        "systemd-run",
        "--user",
        "--scope",
        "-p",
        "MemoryMax=1536M",
        "-p",
        "MemorySwapMax=0",
    ] + bwrap_cmd

subprocess.run(bwrap_cmd, check=True)

cache_file = out_dir / "repo" / "cache" / "solidity-files-cache.json"
assert cache_file.is_file(), f"missing pre-built foundry cache: {cache_file}"
cache_obj = json.loads(cache_file.read_text(encoding="utf-8"))
files_map = cache_obj.get("files") or {}
assert files_map, "empty files map in solidity-files-cache.json"
abs_keys = [k for k in files_map if str(k).startswith("/")]
assert not abs_keys, f"non-relative paths in solidity-files-cache.json: {abs_keys[:5]}"
PY

if [ -n "$(git -C "$OUT_DIR/repo" status --porcelain)" ]; then
    echo "build_offline: dirty git tree in materialized repo" >&2
    exit 1
fi

if [ -e "$OUT_DIR/ground_truth.json" ] || [ -n "$(find "$OUT_DIR" -name '*ground_truth*')" ]; then
    echo "build_offline: ground_truth leaked into offline package" >&2
    exit 1
fi

echo "materialized_offline_package: $OUT_DIR"
