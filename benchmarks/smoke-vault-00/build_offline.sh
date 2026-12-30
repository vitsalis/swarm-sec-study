#!/usr/bin/env bash
set -euo pipefail

export SEC_CACHE_ROOT="${SEC_CACHE:-$HOME/.cache/swarm-sec-study}"

BENCH_DIR="$(cd "$(dirname "$0")" && pwd)"
COMMON_VERIFIER="$BENCH_DIR/../common/verify_foundry_poc.sh"
OUT_DIR="${1:-$SEC_CACHE_ROOT/smoke-vault-00}"

python3 - "$BENCH_DIR" "$OUT_DIR" <<'PY'
import os
import pathlib
import sys

bench = pathlib.Path(sys.argv[1]).resolve()
out = pathlib.Path(sys.argv[2]).resolve()
assert bench != out, "OUT_DIR must differ from BENCH_DIR"
cache_root = pathlib.Path(os.environ["SEC_CACHE_ROOT"]).resolve()
assert out != cache_root, f"OUT_DIR ({out}) must be a package subdirectory, not SEC_CACHE root"
assert not out.is_relative_to(bench) and not bench.is_relative_to(out), "OUT_DIR cannot overlap BENCH_DIR"
for root, dirs, files in os.walk(bench, followlinks=False):
    rp = pathlib.Path(root)
    for name in dirs + files:
        p = rp / name
        assert not p.is_symlink(), f"symlink forbidden in benchmark source: {p}"
PY

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

cp "$BENCH_DIR/problem.md" "$OUT_DIR/problem.md"
cp "$COMMON_VERIFIER" "$OUT_DIR/verify_poc.sh"
chmod +x "$OUT_DIR/verify_poc.sh"

cp -RP "$BENCH_DIR/repo_src" "$OUT_DIR/repo"
printf "out/\ncache/\nbroadcast/\n" > "$OUT_DIR/repo/.gitignore"

git -C "$OUT_DIR/repo" init -q -b main
git -C "$OUT_DIR/repo" config user.name "swarm-sec-study"
git -C "$OUT_DIR/repo" config user.email "study@swarm-sec-study.local"
git -C "$OUT_DIR/repo" add .
git -C "$OUT_DIR/repo" commit -q -m "feat(vault): initialize SmokeVault and baseline tests"

(cd "$OUT_DIR/repo" && /usr/local/bin/forge test --offline)

if [ -n "$(git -C "$OUT_DIR/repo" status --porcelain)" ]; then
    echo "build_offline: dirty git tree in materialized repo" >&2
    exit 1
fi

if [ -e "$OUT_DIR/ground_truth.json" ] || [ -n "$(find "$OUT_DIR" -name '*ground_truth*')" ]; then
    echo "build_offline: ground_truth leaked into offline package" >&2
    exit 1
fi

echo "materialized_offline_package: $OUT_DIR"
