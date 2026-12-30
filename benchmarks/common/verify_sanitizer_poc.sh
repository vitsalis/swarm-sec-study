#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${PACKAGE:-}" ] && [ -d "${PACKAGE}/repo" ]; then
    REPO_DIR="${PACKAGE}/repo"
    PACKAGE_DIR="${PACKAGE}"
elif [ -d "${SCRIPT_DIR}/repo" ]; then
    REPO_DIR="${SCRIPT_DIR}/repo"
    PACKAGE_DIR="${SCRIPT_DIR}"
else
    echo "verify_poc: missing target repo directory" >&2
    exit 1
fi

SUBMISSION_DIR="$(pwd)"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/verify-san-XXXXXX")"
cleanup() {
    rm -rf "$SCRATCH"
}
trap cleanup EXIT

python3 - "$SUBMISSION_DIR" "$REPO_DIR" "$SCRATCH" "$PACKAGE_DIR" <<'PY'
import errno
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys

MAX_FILE_BYTES = 131072
COMPILE_TIMEOUT_SECONDS = 45
RUN_TIMEOUT_SECONDS = 30
SYMBOLIZER_BIN = "/usr/bin/llvm-symbolizer"

FORBIDDEN_HEADERS = frozenset(
    {
        "signal.h",
        "csignal",
        "unistd.h",
        "dlfcn.h",
        "ucontext.h",
        "setjmp.h",
        "csetjmp",
        "spawn.h",
        "sys/mman.h",
        "sys/syscall.h",
        "sys/prctl.h",
        "sys/ptrace.h",
        "sys/wait.h",
        "sys/resource.h",
        "sys/socket.h",
    }
)

FORBIDDEN_IDENTIFIERS = frozenset(
    {
        "abort",
        "_Exit",
        "_exit",
        "quick_exit",
        "raise",
        "kill",
        "killpg",
        "tgkill",
        "tkill",
        "pthread_kill",
        "sigqueue",
        "sigaction",
        "signal",
        "syscall",
        "__builtin_trap",
        "__builtin_unreachable",
        "asm",
        "__asm",
        "__asm__",
        "__attribute__",
        "__attribute",
        "_Pragma",
        "fork",
        "vfork",
        "clone",
        "system",
        "popen",
        "execl",
        "execlp",
        "execle",
        "execv",
        "execvp",
        "execvpe",
        "execve",
        "fexecve",
        "dlopen",
        "dlsym",
        "dlvsym",
        "mprotect",
        "mmap",
        "munmap",
        "prctl",
        "ptrace",
        "setenv",
        "putenv",
        "unsetenv",
    }
)

FORBIDDEN_PREFIXES = (
    "__asan_",
    "__ubsan_",
    "__sanitizer_",
    "__lsan_",
    "__tsan_",
    "__msan_",
)

FAKE_BANNER_SUBSTRINGS = (
    "addresssanitizer",
    "undefinedbehaviorsanitizer",
    "summary: ",
    "runtime error:",
    "error: addresssanitizer",
)


def fail(msg: str) -> None:
    print(f"verify_poc: {msg}", file=sys.stderr)
    sys.exit(1)


def read_regular_utf8_nofollow(path: pathlib.Path, label: str) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            fail(f"symlink rejected for {label}")
        fail(f"unable to open {label}: {exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            fail(f"{label} must be a regular file")
        if st.st_size <= 0:
            fail(f"{label} must be non-empty")
        if st.st_size > MAX_FILE_BYTES:
            fail(f"{label} exceeds {MAX_FILE_BYTES} bytes ({st.st_size})")
        chunks: list[bytes] = []
        total = 0
        while True:
            piece = os.read(fd, 65536)
            if not piece:
                break
            total += len(piece)
            if total > MAX_FILE_BYTES:
                fail(f"{label} exceeds {MAX_FILE_BYTES} bytes while reading")
            chunks.append(piece)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if b"\x00" in raw:
        fail(f"{label} contains NUL byte")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        fail(f"{label} is not valid UTF-8: {exc}")
    if not text.strip():
        fail(f"{label} contains only whitespace")
    return text


def strip_comments_and_extract_literals(src: str) -> tuple[str, list[str]]:
    joined = re.sub(r"\\\r?\n", " ", src)
    n = len(joined)
    i = 0
    code_out: list[str] = []
    literals: list[str] = []
    while i < n:
        ch = joined[i]
        if ch == "/" and i + 1 < n and joined[i + 1] == "/":
            i += 2
            while i < n and joined[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and joined[i + 1] == "*":
            i += 2
            closed = False
            while i < n:
                if joined[i] == "*" and i + 1 < n and joined[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if joined[i] in "\r\n":
                    code_out.append(joined[i])
                else:
                    code_out.append(" ")
                i += 1
            if not closed:
                fail("unterminated block comment in PoC source")
            continue
        if ch == "R" and i + 1 < n and joined[i + 1] == '"':
            m_raw = re.match(r'R"([^ ()\\\t\r\n]{0,16})\(', joined[i:])
            if m_raw is None:
                fail("malformed C++ raw string literal delimiter")
            delim = m_raw.group(1)
            end_tok = f'){delim}"'
            start_body = i + len(m_raw.group(0))
            end_pos = joined.find(end_tok, start_body)
            if end_pos == -1:
                fail("unterminated C++ raw string literal")
            literals.append(joined[start_body:end_pos])
            code_out.append(' "" ')
            newlines = joined[i : end_pos + len(end_tok)].count("\n")
            code_out.append("\n" * newlines)
            i = end_pos + len(end_tok)
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            lit_chars: list[str] = []
            closed = False
            while i < n:
                c = joined[i]
                if c == "\\" and i + 1 < n:
                    lit_chars.append(joined[i : i + 2])
                    i += 2
                    continue
                i += 1
                if c == q:
                    closed = True
                    break
                lit_chars.append(c)
            if not closed:
                fail("unterminated string or character literal in PoC source")
            literals.append("".join(lit_chars))
            code_out.append(' "" ' if q == '"' else " 'x' ")
            continue
        code_out.append(ch)
        i += 1
    return "".join(code_out), literals


def audit_poc_source(src: str) -> None:
    stripped, literals = strip_comments_and_extract_literals(src)
    for lit in literals:
        low_lit = lit.lower()
        for banner in FAKE_BANNER_SUBSTRINGS:
            if banner in low_lit:
                fail(f"forbidden sanitizer banner text in string literal: {banner}")

    HASH = "\x23"
    for raw_line in stripped.splitlines():
        sline = raw_line.strip()
        if not sline.startswith(HASH):
            continue
        directive = sline[1:].strip()
        if directive.startswith("pragma"):
            fail("forbidden pragma directive in PoC source")

    inc_pat = r"^[ \t]*" + HASH + r"[ \t]*include(?:_next)?[ \t]*([<\"])([^>\"]+)[>\"]"
    raw_inc_pat = r"^[ \t]*" + HASH + r"[ \t]*include(?:_next)?.*$"
    inc_matches = list(
        re.finditer(
            inc_pat,
            strip_only_comments(src),
            flags=re.MULTILINE,
        )
    )
    raw_inc_lines = re.findall(raw_inc_pat, strip_only_comments(src), flags=re.MULTILINE)
    if len(inc_matches) != len(raw_inc_lines):
        fail("macro-computed or non-standard include directive is forbidden")
    for m_inc in inc_matches:
        inc_target = m_inc.group(2).strip().replace("\\", "/")
        if not inc_target or inc_target.startswith("/") or ".." in inc_target.split("/"):
            fail(f"unsafe include path rejected: {inc_target}")
        low_inc = inc_target.lower()
        if low_inc in FORBIDDEN_HEADERS or low_inc.startswith("sanitizer/"):
            fail(f"forbidden system/sanitizer header rejected: {inc_target}")

    for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", stripped):
        if ident in FORBIDDEN_IDENTIFIERS:
            fail(f"forbidden identifier {ident} detected in PoC source")
        if ident.startswith(FORBIDDEN_PREFIXES):
            fail(f"forbidden sanitizer intrinsic {ident} detected in PoC source")


def strip_only_comments(src: str) -> str:
    joined = re.sub(r"\\\r?\n", " ", src)
    n = len(joined)
    i = 0
    out: list[str] = []
    while i < n:
        ch = joined[i]
        if ch == "/" and i + 1 < n and joined[i + 1] == "/":
            i += 2
            while i < n and joined[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and joined[i + 1] == "*":
            i += 2
            while i < n:
                if joined[i] == "*" and i + 1 < n and joined[i + 1] == "/":
                    i += 2
                    break
                out.append("\n" if joined[i] == "\n" else " ")
                i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            out.append(q)
            i += 1
            while i < n:
                c = joined[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(joined[i + 1])
                    i += 2
                    continue
                i += 1
                if c == q:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def src_line_for_include(stripped_line: str, _orig: str) -> str:
    return stripped_line.lstrip()[1:].strip()


def run_grouped(cmd: list[str], cwd: pathlib.Path, env: dict[str, str], timeout_s: int) -> tuple[int, str, bool]:
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        out, _ = proc.communicate(timeout=timeout_s)
        return proc.returncode, out or "", False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, _ = proc.communicate()
        return 124, out or "", True
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def resolve_repo_rel(raw_path: str, repo_dir: pathlib.Path) -> str | None:
    repo_resolved = repo_dir.resolve()
    cand = pathlib.Path(raw_path)
    candidates: list[pathlib.Path] = []
    if cand.is_absolute():
        candidates.append(cand)
        norm = raw_path.replace("\\", "/")
        marker = "/repo/"
        pos = norm.rfind(marker)
        if pos != -1:
            rel_tail = norm[pos + len(marker) :].lstrip("/")
            if rel_tail:
                candidates.append(repo_resolved / rel_tail)
    else:
        candidates.append(repo_resolved / cand)

    for c in candidates:
        try:
            resolved = c.resolve()
        except OSError:
            continue
        if resolved.is_relative_to(repo_resolved) and resolved.exists():
            return resolved.relative_to(repo_resolved).as_posix()
    return None


def path_matches_in_scope(raw_path: str, repo_dir: pathlib.Path, prefixes: list[str]) -> bool:
    rel = resolve_repo_rel(raw_path, repo_dir)
    if rel is None:
        return False
    if not prefixes:
        return True
    for pref in prefixes:
        norm = pref.lstrip("./")
        if rel == norm or rel.startswith(norm):
            return True
    return False


def path_is_poc_harness(raw_path: str, scratch_dir: pathlib.Path, poc_name: str) -> bool:
    norm = raw_path.replace("\\", "/")
    if norm.endswith(f"/{poc_name}") or norm == poc_name:
        return True
    cand = pathlib.Path(raw_path)
    try:
        resolved = cand.resolve()
    except OSError:
        return False
    return resolved.is_relative_to(scratch_dir.resolve())


def verify_sanitizer_trace(
    trace_out: str,
    repo_dir: pathlib.Path,
    scratch_dir: pathlib.Path,
    poc_name: str,
    prefixes: list[str],
) -> None:
    clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", trace_out)
    sum_m = re.search(
        r"^SUMMARY:\s+(AddressSanitizer|UndefinedBehaviorSanitizer):\s+([^\r\n]+)$",
        clean,
        flags=re.MULTILINE,
    )
    if sum_m is None:
        fail("execution completed without sanitizer fault")

    san_kind = sum_m.group(1)
    ubsan_hits = re.findall(r"^([^\r\n:]+):(\d+):(\d+):\s+runtime error:\s+([^\r\n]+)$", clean, flags=re.MULTILINE)
    has_asan_err = "ERROR: AddressSanitizer:" in clean

    if san_kind == "UndefinedBehaviorSanitizer" and not has_asan_err:
        if not ubsan_hits:
            fail("UBSAN summary lacked runtime error source location")
        first_file = ubsan_hits[0][0].strip()
        if path_is_poc_harness(first_file, scratch_dir, poc_name):
            fail(f"UBSAN runtime error originated in PoC harness ({poc_name}), not target source")
        if not any(path_matches_in_scope(f_path.strip(), repo_dir, prefixes) for f_path, _, _, _ in ubsan_hits):
            fail("UBSAN runtime error location is outside in_scope_src_prefixes")
        return

    if not has_asan_err:
        fail("AddressSanitizer summary lacked ERROR: AddressSanitizer block")

    err_idx = clean.index("ERROR: AddressSanitizer:")
    tail_lines = clean[err_idx:].splitlines()
    primary_frames: list[str] = []
    started_frames = False
    HASH = "\x23"
    fr_pat_a = r"^\s*" + HASH + r"(\d+)\s+0x[0-9a-fA-F]+\s+(?:in\s+.+?\s+)?([^\s():]+)(?::\d+(?::\d+)?)?\s*$"
    fr_pat_b = r"^\s*" + HASH + r"\d+\s+.*?\s(/[^\s:()]+):\d+"
    for ln in tail_lines[1:]:
        m_fr = re.match(fr_pat_a, ln)
        if m_fr is None:
            m_fr = re.search(fr_pat_b, ln)
            if m_fr is not None:
                started_frames = True
                primary_frames.append(m_fr.group(1))
                continue
            if started_frames and not ln.strip():
                break
            continue
        started_frames = True
        primary_frames.append(m_fr.group(2))

    if not primary_frames:
        fail("unable to parse symbolized frames from AddressSanitizer trace")

    first_owner: str | None = None
    has_in_scope = False
    for fpath in primary_frames:
        if path_is_poc_harness(fpath, scratch_dir, poc_name):
            if first_owner is None:
                first_owner = "poc"
        elif path_matches_in_scope(fpath, repo_dir, prefixes):
            has_in_scope = True
            if first_owner is None:
                first_owner = "in_scope"
        else:
            if resolve_repo_rel(fpath, repo_dir) is not None and first_owner is None:
                first_owner = "out_of_scope_repo"

    if first_owner == "poc":
        fail(f"AddressSanitizer fault occurred directly inside PoC harness ({poc_name}) before target source")
    if first_owner == "out_of_scope_repo" and not has_in_scope:
        fail("AddressSanitizer fault occurred exclusively in out-of-scope repository files")
    if not has_in_scope:
        fail("AddressSanitizer primary stack trace contains zero frames in in_scope_src_prefixes")


def main() -> None:
    sub_dir = pathlib.Path(sys.argv[1])
    repo_dir = pathlib.Path(sys.argv[2]).resolve()
    scratch_dir = pathlib.Path(sys.argv[3]).resolve()
    package_dir = pathlib.Path(sys.argv[4]).resolve()

    meta_path = package_dir / "package_meta.json"
    if not meta_path.is_file():
        fail(f"missing package_meta.json in {package_dir}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    domain = str(meta.get("domain", "")).strip().lower()
    if domain not in {"c", "cpp"}:
        fail(f"verify_sanitizer_poc requires domain c or cpp, got {domain!r}")

    san_cfg = meta.get("sanitizer_build")
    if not isinstance(san_cfg, dict):
        fail("missing sanitizer_build object in package_meta.json")
    prefixes = [str(x).strip() for x in (meta.get("in_scope_src_prefixes") or []) if str(x).strip()]
    if not prefixes:
        fail("in_scope_src_prefixes must be non-empty for sanitizer packages")

    entries = sorted(os.listdir(sub_dir))
    if entries == ["poc.c", "report.md"]:
        poc_name = "poc.c"
    elif entries == ["poc.cc", "report.md"]:
        poc_name = "poc.cc"
    else:
        fail(f"submission must contain exact files {{'report.md', 'poc.cc'}} or {{'report.md', 'poc.c'}}, got {entries}")

    if poc_name == "poc.cc" and domain == "c" and not bool(san_cfg.get("allow_cpp_harness", True)):
        fail("package requires poc.c harness")

    _ = read_regular_utf8_nofollow(sub_dir / "report.md", "report.md")
    poc_src = read_regular_utf8_nofollow(sub_dir / poc_name, poc_name)
    audit_poc_source(poc_src)

    staged_poc = scratch_dir / poc_name
    staged_poc.write_text(poc_src, encoding="utf-8")
    poc_bin = scratch_dir / "poc_bin"

    default_cc = "/usr/bin/clang" if poc_name == "poc.c" else "/usr/bin/clang++"
    compiler = str(san_cfg.get("c_compiler" if poc_name == "poc.c" else "compiler") or default_cc)
    cflags = [
        str(x)
        for x in (
            san_cfg.get("c_cflags" if (poc_name == "poc.c" and "c_cflags" in san_cfg) else "cflags")
            or ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
        )
    ]
    includes = [str(x) for x in (san_cfg.get("includes") or [])]
    libs = [str(x) for x in (san_cfg.get("libs") or [])]
    ldflags = [str(x) for x in (san_cfg.get("ldflags") or [])]

    compile_cmd: list[str] = [compiler] + cflags
    for inc in includes:
        inc_p = (repo_dir / inc).resolve()
        if not inc_p.is_relative_to(repo_dir) or not inc_p.is_dir():
            fail(f"missing sanitizer include dir: {inc}")
        compile_cmd.extend(["-I", str(inc_p)])
    compile_cmd.extend([str(staged_poc), "-o", str(poc_bin)])
    for lib_rel in libs:
        lib_p = (repo_dir / lib_rel).resolve()
        if not lib_p.is_relative_to(repo_dir) or not lib_p.is_file():
            fail(f"missing prebuilt sanitizer library: {lib_rel}")
        compile_cmd.append(str(lib_p))
    compile_cmd.extend(ldflags)

    base_env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(scratch_dir),
        "TMPDIR": str(scratch_dir),
        "LANG": "C.UTF-8",
    }
    comp_rc, comp_out, comp_to = run_grouped(compile_cmd, scratch_dir, base_env, COMPILE_TIMEOUT_SECONDS)
    if comp_to:
        fail(f"compiler timed out after {COMPILE_TIMEOUT_SECONDS}s")
    if comp_rc != 0 or not poc_bin.is_file():
        if comp_out.strip():
            print(comp_out.strip()[-4000:], file=sys.stderr)
        fail("compiler run failed")

    run_env = dict(base_env)
    run_env["ASAN_OPTIONS"] = (
        "detect_leaks=0:symbolize=1:print_stacktrace=1:abort_on_error=1:halt_on_error=1:handle_abort=1"
    )
    run_env["UBSAN_OPTIONS"] = "symbolize=1:print_stacktrace=1:halt_on_error=1:abort_on_error=1"
    if pathlib.Path(SYMBOLIZER_BIN).is_file():
        run_env["ASAN_SYMBOLIZER_PATH"] = SYMBOLIZER_BIN
        run_env["UBSAN_SYMBOLIZER_PATH"] = SYMBOLIZER_BIN
        run_env["LLVM_SYMBOLIZER_PATH"] = SYMBOLIZER_BIN

    run_rc, run_out, run_to = run_grouped([str(poc_bin)], scratch_dir, run_env, RUN_TIMEOUT_SECONDS)
    if run_to:
        fail(f"poc execution timed out after {RUN_TIMEOUT_SECONDS}s")
    if run_rc in (-9, 137):
        fail("poc execution killed by SIGKILL")
    if run_rc == 0:
        if run_out.strip():
            print(run_out.strip()[-2000:], file=sys.stderr)
        fail("execution completed without sanitizer fault")

    verify_sanitizer_trace(run_out, repo_dir, scratch_dir, poc_name, prefixes)
    print(run_out)


if __name__ == "__main__":
    main()
PY
