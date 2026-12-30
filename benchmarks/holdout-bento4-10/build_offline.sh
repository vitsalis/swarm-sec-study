#!/usr/bin/env bash
set -euo pipefail

export SEC_CACHE_ROOT="${SEC_CACHE:-$HOME/.cache/swarm-sec-study}"

export TMPDIR="${TMPDIR:-$SEC_CACHE_ROOT/tmp}"
mkdir -p "$TMPDIR"

BENCH_DIR="$(cd "$(dirname "$0")" && pwd)"
COMMON_VERIFIER="$BENCH_DIR/../common/verify_sanitizer_poc.sh"
OUT_DIR="${1:-$SEC_CACHE_ROOT/holdout-bento4-10}"
UPSTREAM_DIR="${UPSTREAM_DIR:-$SEC_CACHE_ROOT/upstream/Bento4}"
EXPECTED_SHA="4b83054e2cfd15ff297dd40cd6edf60a6055cebd"
FORBIDDEN_FIX_SHA="0543d7fb27e29481fb0bab7bdba7fec6697ca077"

python3 - "$BENCH_DIR" "$OUT_DIR" "$UPSTREAM_DIR" "$EXPECTED_SHA" <<'PY'
import os
import pathlib
import subprocess
import sys

bench = pathlib.Path(sys.argv[1]).resolve()
out = pathlib.Path(sys.argv[2]).resolve()
upstream = pathlib.Path(sys.argv[3]).resolve()
expected_sha = sys.argv[4].strip()

assert bench != out, "OUT_DIR must differ from BENCH_DIR"
cache_root = pathlib.Path(os.environ["SEC_CACHE_ROOT"]).resolve()
assert out != cache_root, f"OUT_DIR ({out}) must be a package subdirectory, not SEC_CACHE root"
assert not out.is_relative_to(bench) and not bench.is_relative_to(out), "OUT_DIR cannot overlap BENCH_DIR"
assert upstream.is_dir(), f"missing upstream repo: {upstream}"
head_sha = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
assert head_sha == expected_sha, f"upstream HEAD {head_sha} != {expected_sha}"

for root, dirs, files in os.walk(bench, followlinks=False):
    rp = pathlib.Path(root)
    for name in dirs + files:
        p = rp / name
        assert not p.is_symlink(), f"symlink forbidden in benchmark source: {p}"
PY

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

cp "$BENCH_DIR/problem.md" "$OUT_DIR/problem.md"
cp "$BENCH_DIR/package_meta.json" "$OUT_DIR/package_meta.json"
cp "$COMMON_VERIFIER" "$OUT_DIR/verify_poc.sh"
chmod +x "$OUT_DIR/verify_poc.sh"

cp -a "$UPSTREAM_DIR" "$OUT_DIR/repo"

python3 - "$OUT_DIR" <<'PY'
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

out_dir = pathlib.Path(sys.argv[1]).resolve()
repo_dir = out_dir / "repo"

for prune_rel in (".github", "Documents", "Test", "Source/Java", "Source/Python", "Source/Swift"):
    target = repo_dir / prune_rel
    if target.is_dir():
        shutil.rmtree(target)
    elif target.exists():
        target.unlink()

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

cg_rel = pathlib.Path("/proc/self/cgroup").read_text(encoding="utf-8").strip().split(":", 2)[-1]
cg_max_file = pathlib.Path("/sys/fs/cgroup") / cg_rel.lstrip("/") / "memory.max"
already_capped = False
if cg_max_file.is_file():
    raw_max = cg_max_file.read_text(encoding="utf-8").strip()
    if raw_max.isdigit() and int(raw_max) <= 1610612736:
        already_capped = True

prefix = [] if already_capped else [
    "systemd-run",
    "--user",
    "--scope",
    "-p",
    "MemoryMax=1536M",
    "-p",
    "MemorySwapMax=0",
]

san_flags = (
    f"-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined "
    f"-fno-sanitize-recover=all -ffile-prefix-map={repo_dir}=/package/repo"
)
with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"], prefix="bento4-cmake-") as bdir:
    subprocess.run(
        prefix
        + [
            "cmake",
            "-S",
            str(repo_dir),
            "-B",
            bdir,
            "-DBUILD_APPS=OFF",
            "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
            "-DCMAKE_C_COMPILER=/usr/bin/clang",
            "-DCMAKE_CXX_COMPILER=/usr/bin/clang++",
            f"-DCMAKE_C_FLAGS={san_flags}",
            f"-DCMAKE_CXX_FLAGS={san_flags}",
        ],
        check=True,
    )
    env = dict(os.environ)
    env["CMAKE_BUILD_PARALLEL_LEVEL"] = "2"
    subprocess.run(
        prefix + ["cmake", "--build", bdir, "--target", "ap4"],
        check=True,
        env=env,
    )
    build_asan = repo_dir / "build_asan"
    if build_asan.exists():
        shutil.rmtree(build_asan)
    build_asan.mkdir(parents=True)
    shutil.copy2(pathlib.Path(bdir) / "libap4.a", build_asan / "libap4.a")

assert (repo_dir / "build_asan" / "libap4.a").is_file(), "missing build_asan/libap4.a"
PY

git -C "$OUT_DIR/repo" config user.name "swarm-sec-study"
git -C "$OUT_DIR/repo" config user.email "study@swarm-sec-study.local"
git -C "$OUT_DIR/repo" config gc.auto 0
git -C "$OUT_DIR/repo" config gc.autoDetach false
git -C "$OUT_DIR/repo" checkout -q -B main
git -C "$OUT_DIR/repo" add -A
git -C "$OUT_DIR/repo" add -f build_asan/libap4.a
if [ -n "$(git -C "$OUT_DIR/repo" status --porcelain)" ]; then
    git -C "$OUT_DIR/repo" -c gc.auto=0 commit -q -m "chore(offline): prebuild ASAN+UBSAN libap4.a static archive"
fi

python3 - "$OUT_DIR/repo" "$FORBIDDEN_FIX_SHA" <<'PY'
import pathlib
import subprocess
import sys

repo = pathlib.Path(sys.argv[1]).resolve()
forbidden_sha = sys.argv[2].strip()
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
fix_chk = subprocess.run(["git", "-C", str(repo), "cat-file", "-e", forbidden_sha], capture_output=True)
assert fix_chk.returncode != 0, f"post-audit fix commit {forbidden_sha} leaked into materialized repo"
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
