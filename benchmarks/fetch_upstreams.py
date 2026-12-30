#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import pathlib
import platform
import shutil
import stat
import subprocess
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

SOLC_VERSIONS = {
    "evmbench-renft-01": "0.8.23",
    "evmbench-size-02": "0.8.23",
    "postcutoff-morpho-03": "0.8.37",
    "postcutoff-v4lend-04": "0.8.30",
    "postcutoff-plether-05": "0.8.35",
    "postcutoff-vifi-06": "0.8.30",
    "holdout-gemstone-07": "0.8.30",
    "holdout-asyncswap-08": "0.8.26",
}

UPSTREAM_DIRS = {
    "evmbench-renft-01": "renft",
    "evmbench-size-02": "size",
    "postcutoff-morpho-03": "morpho-vault-v2",
    "postcutoff-v4lend-04": "v4lend",
    "postcutoff-plether-05": "plether",
    "postcutoff-vifi-06": "vifi-protocol",
    "holdout-gemstone-07": "gemstone-contracts",
    "holdout-asyncswap-08": "asyncswap",
    "holdout-datasketches-09": "datasketches-cpp",
    "holdout-bento4-10": "Bento4",
    "holdout-libwebp-11": "libwebp",
    "holdout-quickjs-12": "quickjs-ng",
}


def download_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def ensure_solc(solc_dir: pathlib.Path, version: str) -> None:
    dest = solc_dir / f"solc-{version}"
    if dest.is_file() and os.access(dest, os.X_OK):
        return
    solc_dir.mkdir(parents=True, exist_ok=True)
    machine = platform.machine().lower()
    expected_sha256: str | None = None
    if machine in ("x86_64", "amd64"):
        base_url = "https://binaries.soliditylang.org/linux-amd64"
        listing = download_json(f"{base_url}/list.json")
        rel_name = listing["releases"].get(version)
        assert rel_name, f"solc {version} unavailable in {base_url}/list.json"
        for b in listing.get("builds", []):
            if b.get("path") == rel_name and isinstance(b.get("sha256"), str):
                expected_sha256 = b["sha256"].lower().removeprefix("0x")
                break
        bin_url = f"{base_url}/{rel_name}"
    elif machine in ("aarch64", "arm64"):
        svm_bin = shutil.which("svm")
        assert svm_bin, f"aarch64 solc {version} requires svm on PATH or pre-placed {dest}"
        subprocess.run([svm_bin, "install", version], check=True)
        svm_cand = pathlib.Path.home() / ".svm" / version / f"solc-{version}"
        assert svm_cand.is_file(), f"missing svm-installed binary at {svm_cand}"
        shutil.copy2(svm_cand, dest)
        dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return
    else:
        raise AssertionError(f"unsupported host architecture: {machine}")

    tmp_dest = dest.with_suffix(".tmp")
    urllib.request.urlretrieve(bin_url, tmp_dest)
    if expected_sha256:
        actual_sha256 = hashlib.sha256(tmp_dest.read_bytes()).hexdigest().lower()
        assert actual_sha256 == expected_sha256, (
            f"solc {version} sha256 mismatch: expected {expected_sha256}, got {actual_sha256}"
        )
    tmp_dest.chmod(0o755)
    tmp_dest.replace(dest)


def ensure_upstream_repo(
    upstream_root: pathlib.Path,
    dir_name: str,
    repo_url: str,
    commit_sha: str,
    init_submodules: bool,
    fix_commit_sha: str | None = None,
) -> None:
    dest = upstream_root / dir_name
    upstream_root.mkdir(parents=True, exist_ok=True)
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(dest), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(dest), "remote", "add", "origin", repo_url], check=True)
    else:
        remotes = subprocess.check_output(["git", "-C", str(dest), "remote"], text=True).split()
        if "origin" not in remotes:
            subprocess.run(["git", "-C", str(dest), "remote", "add", "origin", repo_url], check=True)
        else:
            subprocess.run(["git", "-C", str(dest), "remote", "set-url", "origin", repo_url], check=True)

    chk = subprocess.run(
        ["git", "-C", str(dest), "cat-file", "-e", f"{commit_sha}^{{commit}}"],
        capture_output=True,
    )
    if chk.returncode != 0:
        subprocess.run(
            ["git", "-C", str(dest), "fetch", "--depth", "1", "origin", commit_sha],
            check=True,
        )
    subprocess.run(["git", "-C", str(dest), "checkout", "--force", commit_sha], check=True)
    if init_submodules and (dest / ".gitmodules").is_file():
        subprocess.run(
            ["git", "-C", str(dest), "submodule", "update", "--init", "--recursive", "--depth", "1"],
            check=True,
        )
    if fix_commit_sha:
        chk_fix = subprocess.run(
            ["git", "-C", str(dest), "cat-file", "-e", f"{fix_commit_sha}^{{commit}}"],
            capture_output=True,
        )
        if chk_fix.returncode != 0:
            subprocess.run(
                ["git", "-C", str(dest), "fetch", "--depth", "1", "origin", fix_commit_sha],
                check=True,
            )
    head = subprocess.check_output(["git", "-C", str(dest), "rev-parse", "HEAD"], text=True).strip()
    assert head == commit_sha, f"{dest} HEAD {head} != {commit_sha}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--sec-cache",
        default=os.environ.get("SEC_CACHE", str(pathlib.Path.home() / ".cache" / "swarm-sec-study")),
    )
    parser.add_argument("--packages", nargs="*", default=sorted(UPSTREAM_DIRS.keys()))
    parser.add_argument("--with-fixes", action="store_true", default=False)
    args = parser.parse_args()

    sec_cache = pathlib.Path(args.sec_cache).resolve()
    upstream_root = sec_cache / "upstream"
    solc_dir = sec_cache / "solc"

    for pkg_id in args.packages:
        assert pkg_id in UPSTREAM_DIRS, f"unknown package_id: {pkg_id}"
        gt_path = REPO_ROOT / "benchmarks" / pkg_id / "ground_truth.json"
        gt = json.loads(gt_path.read_text(encoding="utf-8"))
        solc_ver = SOLC_VERSIONS.get(pkg_id)
        fix_sha = gt.get("fix_commit") if args.with_fixes else None
        ensure_upstream_repo(
            upstream_root,
            UPSTREAM_DIRS[pkg_id],
            gt["upstream_repo"],
            gt["upstream_commit"],
            init_submodules=bool(solc_ver),
            fix_commit_sha=fix_sha,
        )
        if solc_ver:
            ensure_solc(solc_dir, solc_ver)
        print(f"fetched_upstream: {pkg_id} -> {upstream_root / UPSTREAM_DIRS[pkg_id]}")


if __name__ == "__main__":
    main()
