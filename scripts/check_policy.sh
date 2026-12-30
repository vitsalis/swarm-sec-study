#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

python3 - "$ROOT_DIR" <<'PY'
import ast
import fnmatch
import io
import os
import pathlib
import subprocess
import sys
import tokenize

root = pathlib.Path(sys.argv[1]).resolve()
assert root.is_dir(), f"missing root directory: {root}"

if (root / ".git").exists():
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        capture_output=True,
        check=True,
    )
    raw_paths = [p for p in proc.stdout.decode("utf-8").split("\0") if p]
else:
    skip_dirs = {".git", "__pycache__", ".sec-cache", "sec-cache", "runs", ".worktrees"}
    raw_paths = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in filenames:
            if fn == ".DS_Store" or fn.endswith((".pyc", ".pyo", ".pyd")):
                continue
            raw_paths.append(str((pathlib.Path(dirpath) / fn).relative_to(root)))
assert raw_paths, "no tracked or untracked files found in repository"

HASH = "\x23"
SHEBANG = "\x23!"
SLASH = "\x2f"
STAR = "\x2a"

C_LIKE_SUFFIXES = {".sol", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
CHECKED_SUFFIXES = {".py", ".sh", ".toml", ".yaml", ".yml", ".md"} | C_LIKE_SUFFIXES


def find_c_like_comment_lines(src: str) -> list[int]:
    bad_lines: list[int] = []
    n = len(src)
    i = 0
    line = 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                c = src[i]
                if c == "\n":
                    line += 1
                if c == "\\" and i + 1 < n:
                    if src[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                i += 1
                if c == q:
                    break
            continue
        if ch == SLASH and i + 1 < n and src[i + 1] == SLASH:
            bad_lines.append(line)
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == SLASH and i + 1 < n and src[i + 1] == STAR:
            bad_lines.append(line)
            i += 2
            while i < n:
                if src[i] == "\n":
                    line += 1
                if src[i] == STAR and i + 1 < n and src[i + 1] == SLASH:
                    i += 2
                    break
                i += 1
            continue
        i += 1
    return sorted(set(bad_lines))


violations = []

for rel in sorted(set(raw_paths)):
    path = root / rel
    if not path.exists() or path.is_dir():
        continue
    name = path.name
    lower_name = name.lower()
    if fnmatch.fnmatch(lower_name, "*auth*.json") or fnmatch.fnmatch(lower_name, ".env*"):
        violations.append(f"{rel}: forbidden credential or environment file")
        continue

    suffix = path.suffix.lower()
    if suffix not in CHECKED_SUFFIXES:
        continue

    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()

    if suffix == ".py":
        if lines and lines[0].startswith(HASH) and not lines[0].startswith(SHEBANG):
            violations.append(f"{rel}:1: python line 1 comment is not a shebang")
        tok_reader = io.StringIO(text).readline
        for tok in tokenize.generate_tokens(tok_reader):
            if tok.type == tokenize.COMMENT:
                row, col = tok.start
                if row == 1 and col == 0 and tok.string.startswith(SHEBANG):
                    continue
                violations.append(f"{rel}:{row}:{col + 1}: forbidden python comment")
        tree = ast.parse(text, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                if ast.get_docstring(node, clean=False) is not None:
                    lineno = getattr(node, "lineno", 1)
                    violations.append(f"{rel}:{lineno}: forbidden python docstring")
            body = getattr(node, "body", None)
            if isinstance(body, list):
                for stmt in body:
                    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                        violations.append(f"{rel}:{stmt.lineno}: forbidden standalone string literal")

    elif suffix == ".sh":
        for idx, line in enumerate(lines, start=1):
            if idx == 1 and line.startswith(SHEBANG):
                continue
            if HASH in line:
                violations.append(f"{rel}:{idx}: forbidden shell comment or hash character")

    elif suffix in {".toml", ".yaml", ".yml"}:
        for idx, line in enumerate(lines, start=1):
            if HASH in line:
                violations.append(f"{rel}:{idx}: forbidden config comment")

    elif suffix in C_LIKE_SUFFIXES:
        for bad_ln in find_c_like_comment_lines(text):
            violations.append(f"{rel}:{bad_ln}: forbidden C/C++/Solidity comment")

    elif suffix == ".md":
        in_fence = False
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence or stripped.startswith("|"):
                continue
            if (stripped.startswith("<http://") or stripped.startswith("<https://")) and stripped.endswith(">") and " " not in stripped:
                continue
            if stripped.startswith("[") and "](" in stripped and stripped.endswith(")") and stripped.count("[") == 1 and " " not in stripped.split("](", 1)[1]:
                continue
            if len(line) > 80:
                violations.append(f"{rel}:{idx}: markdown line length {len(line)} exceeds 80 columns")

if violations:
    for item in violations:
        print(f"POLICY_VIOLATION: {item}", file=sys.stderr)
    sys.exit(1)

print(f"policy_ok: checked {len(set(raw_paths))} files")
PY
