#!/usr/bin/env bash
set -euo pipefail

export FOUNDRY_JOBS=1

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${PACKAGE:-}" ] && [ -d "${PACKAGE}/repo" ]; then
    REPO_DIR="${PACKAGE}/repo"
    PACKAGE_DIR="${PACKAGE}"
elif [ -n "${PACKAGE:-}" ] && [ -d "${PACKAGE}/repo_src" ]; then
    REPO_DIR="${PACKAGE}/repo_src"
    PACKAGE_DIR="${PACKAGE}"
elif [ -d "${SCRIPT_DIR}/repo" ]; then
    REPO_DIR="${SCRIPT_DIR}/repo"
    PACKAGE_DIR="${SCRIPT_DIR}"
elif [ -d "${SCRIPT_DIR}/repo_src" ]; then
    REPO_DIR="${SCRIPT_DIR}/repo_src"
    PACKAGE_DIR="${SCRIPT_DIR}"
else
    echo "verify_poc: missing target repo directory" >&2
    exit 1
fi

SUBMISSION_DIR="$(pwd)"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/verify-XXXXXX")"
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
import shutil
import signal
import stat
import subprocess
import sys
import tomllib

MAX_FILE_BYTES = 131072
FORGE_BIN = "/usr/local/bin/forge"
DEFAULT_SOLC_BIN = "/usr/local/bin/solc"
FORGE_TIMEOUT_SECONDS = 95
VM_HEX_LOWER = "0x7109709ecfa91a80626ff3989d68f67f5b1dd12d"
VM_DEC_STR = "645326474426547203313410069153905908525362434349"

ALLOWED_VM_METHODS = frozenset(
    {
        "addr",
        "createWallet",
        "rememberKey",
        "prank",
        "startPrank",
        "stopPrank",
        "warp",
        "roll",
        "fee",
        "chainId",
        "getBlockNumber",
        "getBlockTimestamp",
        "expectRevert",
        "expectPartialRevert",
        "expectEmit",
        "recordLogs",
        "getRecordedLogs",
        "load",
        "getNonce",
        "computeCreateAddress",
        "computeCreate2Address",
        "toString",
        "sign",
        "label",
        "assume",
        "deal",
    }
)

BANNED_VM_DOT_METHODS = (
    "mockCall",
    "mockCallRevert",
    "mockCalls",
    "clearMockedCalls",
    "mockFunction",
    "etch",
    "store",
    "ffi",
    "writeFile",
    "writeLine",
    "readFile",
    "readFileBinary",
    "readLine",
    "closeFile",
    "removeFile",
    "copyFile",
    "createDir",
    "removeDir",
    "fsMetadata",
    "projectRoot",
    "setEnv",
    "envString",
    "envUint",
    "envAddress",
    "envBytes",
    "envBytes32",
    "envBool",
    "envInt",
    "envOr",
    "rpc",
    "eth_getProof",
    "createFork",
    "createSelectFork",
    "selectFork",
    "rollFork",
    "makePersistent",
    "revokePersistent",
    "transact",
    "allowCheatcodes",
    "coinbase",
    "prevrandao",
    "difficulty",
    "txGasPrice",
    "broadcast",
    "startBroadcast",
    "stopBroadcast",
    "setNonce",
    "setNonceUnsafe",
    "resetNonce",
    "deployCode",
    "deployCodeTo",
    "getCode",
    "getDeployedCode",
    "setArbitraryStorage",
    "copyStorage",
    "arbitraryStorage",
    "snapshot",
    "revertTo",
    "revertToAndDelete",
    "snapshotState",
    "revertToState",
    "revertToStateAndDelete",
    "sleep",
    "unixTime",
    "prompt",
    "promptSecret",
    "promptSecretUint",
    "parseJson",
    "writeJson",
    "serializeJson",
)

BANNED_ANY_CALL_METHODS = (
    "mockCall",
    "mockCallRevert",
    "mockCalls",
    "clearMockedCalls",
    "mockFunction",
    "etch",
    "store",
    "ffi",
    "writeFile",
    "writeLine",
    "readFile",
    "readFileBinary",
    "setEnv",
    "rpc",
    "createFork",
    "createSelectFork",
    "selectFork",
    "rollFork",
    "allowCheatcodes",
    "deployCode",
    "deployCodeTo",
    "getCode",
    "getDeployedCode",
    "setArbitraryStorage",
    "copyStorage",
    "revertToState",
)


def fail(msg: str) -> None:
    print(f"verify_poc: {msg}", file=sys.stderr)
    sys.exit(1)


def load_package_meta(package_dir: pathlib.Path) -> tuple[str, list[str]]:
    meta_path = package_dir / "package_meta.json"
    if not meta_path.is_file():
        return ".", []
    raw = read_regular_nofollow_once(meta_path, MAX_FILE_BYTES)
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        fail(f"malformed package_meta.json: {exc}")
    if not isinstance(data, dict):
        fail("package_meta.json must be a JSON object")
    raw_sub = data.get("foundry_subdir", ".")
    if not isinstance(raw_sub, str) or not raw_sub.strip():
        fail("package_meta.json foundry_subdir must be a non-empty string")
    foundry_subdir = raw_sub.strip()
    pure_sub = pathlib.PurePosixPath(foundry_subdir)
    if pure_sub.is_absolute() or ".." in pure_sub.parts:
        fail(f"invalid foundry_subdir in package_meta.json: {foundry_subdir}")
    raw_prefixes = data.get("in_scope_src_prefixes", [])
    if not isinstance(raw_prefixes, list) or any(not isinstance(x, str) or not x.strip() for x in raw_prefixes):
        fail("package_meta.json in_scope_src_prefixes must be a list of non-empty strings")
    prefixes = [x.strip() for x in raw_prefixes]
    return foundry_subdir, prefixes


def resolve_solc_bin(package_dir: pathlib.Path) -> str:
    pkg_solc = package_dir / "solc" / "solc"
    if pkg_solc.is_file() and not pkg_solc.is_symlink():
        sandbox_pkg = pathlib.Path("/package")
        sandbox_solc = sandbox_pkg / "solc" / "solc"
        if sandbox_solc.is_file() and package_dir.resolve() == sandbox_pkg.resolve():
            return "/package/solc/solc"
        return str(pkg_solc.resolve())
    return DEFAULT_SOLC_BIN


def read_regular_nofollow_once(path: pathlib.Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            fail(f"{path.name} is a symlink")
        fail(f"cannot open {path.name}: {exc}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            fail(f"{path.name} is not a regular file")
        chunks = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                fail(f"{path.name} exceeds {max_bytes} bytes")
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def stage_submission(sub_dir: pathlib.Path, staged_dir: pathlib.Path) -> tuple[str, str, bytes]:
    assert sub_dir.is_dir(), f"missing submission dir: {sub_dir}"
    entries = []
    with os.scandir(sub_dir) as it:
        for entry in it:
            entries.append(entry.name)
            if entry.is_symlink():
                fail(f"symlink forbidden in submission directory: {entry.name}")
    expected = {"report.md", "PoC.t.sol"}
    actual = set(entries)
    if actual != expected:
        extra = sorted(actual - expected)
        missing = sorted(expected - actual)
        if extra:
            fail(f"unexpected extra entries in submission directory: {extra}")
        fail(f"missing required files in submission directory: {missing}")

    staged_dir.mkdir(parents=True, exist_ok=True)
    decoded: dict[str, str] = {}
    raw_map: dict[str, bytes] = {}
    for name in ("report.md", "PoC.t.sol"):
        raw = read_regular_nofollow_once(sub_dir / name, MAX_FILE_BYTES)
        if len(raw) == 0:
            fail(f"{name} is empty")
        if b"\x00" in raw:
            fail(f"{name} contains NUL byte")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            fail(f"{name} is not valid UTF-8: {exc}")
        if not text.strip():
            fail(f"{name} contains only whitespace")
        (staged_dir / name).write_bytes(raw)
        decoded[name] = text
        raw_map[name] = raw
    return decoded["report.md"], decoded["PoC.t.sol"], raw_map["PoC.t.sol"]


def strip_solidity_comments(source: str) -> tuple[str, str]:
    n = len(source)
    i = 0
    out_keep_str: list[str] = []
    out_blank_str: list[str] = []

    while i < n:
        ch = source[i]
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            out_keep_str.append("  ")
            out_blank_str.append("  ")
            i += 2
            while i < n and source[i] not in "\r\n":
                out_keep_str.append(" ")
                out_blank_str.append(" ")
                i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            out_keep_str.append("  ")
            out_blank_str.append("  ")
            i += 2
            closed = False
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out_keep_str.append("  ")
                    out_blank_str.append("  ")
                    i += 2
                    closed = True
                    break
                if source[i] in "\r\n":
                    out_keep_str.append(source[i])
                    out_blank_str.append(source[i])
                else:
                    out_keep_str.append(" ")
                    out_blank_str.append(" ")
                i += 1
            if not closed:
                fail("unterminated block comment in Solidity source")
            continue

        prefix_len = 0
        if source.startswith(('unicode"', "unicode'"), i):
            prefix_len = 7
        elif source.startswith(('hex"', "hex'"), i):
            prefix_len = 3
        elif ch in ('"', "'"):
            prefix_len = 0
        else:
            out_keep_str.append(ch)
            out_blank_str.append(ch)
            i += 1
            continue

        if prefix_len > 0 and i > 0 and (source[i - 1].isalnum() or source[i - 1] in "_$"):
            out_keep_str.append(ch)
            out_blank_str.append(ch)
            i += 1
            continue

        for k in range(prefix_len):
            out_keep_str.append(source[i + k])
            out_blank_str.append(" ")
        i += prefix_len
        quote = source[i]
        out_keep_str.append(quote)
        out_blank_str.append(quote)
        i += 1
        closed_str = False
        while i < n:
            c = source[i]
            if c == "\\":
                out_keep_str.append(c)
                out_blank_str.append(" ")
                i += 1
                if i < n:
                    out_keep_str.append(source[i])
                    out_blank_str.append(" ")
                    i += 1
                continue
            if c == quote:
                out_keep_str.append(c)
                out_blank_str.append(c)
                i += 1
                closed_str = True
                break
            if c in "\r\n":
                out_keep_str.append(c)
                out_blank_str.append(c)
            else:
                out_keep_str.append(c)
                out_blank_str.append(" ")
            i += 1
        if not closed_str:
            fail("unterminated string literal in Solidity source")

    return "".join(out_keep_str), "".join(out_blank_str)


def find_matching_brace(text: str, open_pos: int) -> int:
    assert text[open_pos] == "{"
    depth = 0
    for idx in range(open_pos, len(text)):
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
            if depth == 0:
                return idx
    fail("unbalanced braces in Solidity source")
    return -1


def parse_solidity_contracts(code_skeleton: str) -> list[dict]:
    pattern = re.compile(
        r"\b(abstract\s+contract|contract|library|interface)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
        r"(?:\s+is\s+([^{]+?))?\s*\{",
        flags=re.DOTALL,
    )
    contracts = []
    pos = 0
    while pos < len(code_skeleton):
        m = pattern.search(code_skeleton, pos)
        if not m:
            break
        prefix_before = code_skeleton[: m.start()]
        if prefix_before.count("{") != prefix_before.count("}"):
            pos = m.end()
            continue
        kind = " ".join(m.group(1).split())
        name = m.group(2)
        raw_bases = m.group(3) or ""
        open_brace = m.end() - 1
        close_brace = find_matching_brace(code_skeleton, open_brace)
        body = code_skeleton[open_brace + 1 : close_brace]

        bases: list[str] = []
        if raw_bases.strip():
            depth_paren = 0
            cur: list[str] = []
            parts: list[str] = []
            for ch in raw_bases:
                if ch == "(":
                    depth_paren += 1
                elif ch == ")":
                    depth_paren = max(0, depth_paren - 1)
                elif ch == "," and depth_paren == 0:
                    parts.append("".join(cur))
                    cur = []
                    continue
                if depth_paren == 0:
                    cur.append(ch)
            if cur:
                parts.append("".join(cur))
            for part in parts:
                cleaned = part.strip()
                if not cleaned:
                    continue
                ident = cleaned.split(".")[-1].strip()
                ident_m = re.match(r"^([A-Za-z_$][A-Za-z0-9_$]*)", ident)
                if ident_m:
                    bases.append(ident_m.group(1))

        test_funcs = re.findall(r"\bfunction\s+(test[A-Za-z0-9_$]*)\s*\(", body)
        fuzz_or_inv = re.findall(r"\bfunction\s+((?:invariant|statefulFuzz)[A-Za-z0-9_$]*)\s*\(", body)
        contracts.append(
            {
                "kind": kind,
                "name": name,
                "bases": bases,
                "test_funcs": test_funcs,
                "fuzz_or_inv": fuzz_or_inv,
            }
        )
        pos = close_brace + 1
    return contracts


def assert_no_symlinks(directory: pathlib.Path) -> None:
    if directory.is_symlink():
        fail(f"repo root is a symlink: {directory}")
    for root, dirs, files in os.walk(directory, followlinks=False):
        root_p = pathlib.Path(root)
        for name in dirs + files:
            candidate = root_p / name
            if candidate.is_symlink():
                fail(f"symlink inside repo is forbidden: {candidate}")


def toml_quote(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def toml_scalar(val: object) -> str:
    if type(val) is bool:
        return "true" if val else "false"
    if type(val) is int:
        return str(val)
    if isinstance(val, str):
        return toml_quote(val)
    if isinstance(val, list):
        return "[" + ", ".join(toml_scalar(x) for x in val) + "]"
    raise AssertionError(f"unsupported TOML value type: {type(val).__name__}")


def read_foundry_layout(foundry_root: pathlib.Path) -> tuple[str, str, dict]:
    toml_path = foundry_root / "foundry.toml"
    existing_default: dict = {}
    if toml_path.is_file():
        parsed = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict):
            prof = parsed.get("profile")
            if isinstance(prof, dict) and isinstance(prof.get("default"), dict):
                existing_default = prof["default"]
    src_val = existing_default.get("src") if isinstance(existing_default.get("src"), str) else "src"
    test_val = existing_default.get("test") if isinstance(existing_default.get("test"), str) else "test"
    for field_name, val in (("src", src_val), ("test", test_val)):
        p = pathlib.PurePosixPath(val)
        if p.is_absolute() or ".." in p.parts:
            fail(f"invalid {field_name} path in foundry.toml: {val}")
    return src_val, test_val, existing_default


def write_hardened_foundry_toml(foundry_root: pathlib.Path, existing_default: dict, solc_bin: str) -> None:
    toml_path = foundry_root / "foundry.toml"
    src_val = existing_default.get("src") if isinstance(existing_default.get("src"), str) else "src"
    test_val = existing_default.get("test") if isinstance(existing_default.get("test"), str) else "test"
    out_val = existing_default.get("out") if isinstance(existing_default.get("out"), str) else "out"
    libs_raw = existing_default.get("libs")
    if isinstance(libs_raw, list) and all(isinstance(x, str) for x in libs_raw):
        libs_list = libs_raw
    else:
        libs_list = ["lib"]

    lines = [
        "[profile.default]",
        f"src = {toml_quote(src_val)}",
        f"test = {toml_quote(test_val)}",
        f"out = {toml_quote(out_val)}",
    ]
    if isinstance(existing_default.get("cache_path"), str):
        lines.append(f"cache_path = {toml_quote(existing_default['cache_path'])}")
    if isinstance(existing_default.get("script"), str):
        lines.append(f"script = {toml_quote(existing_default['script'])}")

    lines.extend(
        [
            "libs = [" + ", ".join(toml_quote(x) for x in libs_list) + "]",
            f"solc = {toml_quote(solc_bin)}",
            "jobs = 1",
            "auto_detect_solc = false",
            "offline = true",
            "dynamic_test_linking = false",
            "ffi = false",
            "fs_permissions = []",
            "allow_paths = []",
            "include_paths = []",
        ]
    )

    for str_key in ("evm_version", "bytecode_hash"):
        if isinstance(existing_default.get(str_key), str):
            lines.append(f"{str_key} = {toml_quote(existing_default[str_key])}")
    for bool_key in (
        "optimizer",
        "via_ir",
        "cbor_metadata",
        "sparse_mode",
        "auto_detect_remappings",
        "allow_internal_expect_revert",
    ):
        if type(existing_default.get(bool_key)) is bool:
            lines.append(f"{bool_key} = {toml_scalar(existing_default[bool_key])}")
    if type(existing_default.get("optimizer_runs")) is int:
        lines.append(f"optimizer_runs = {existing_default['optimizer_runs']}")

    for list_str_key in ("skip", "remappings", "extra_output", "extra_output_files"):
        raw_list = existing_default.get(list_str_key)
        if isinstance(raw_list, list) and all(isinstance(x, str) for x in raw_list):
            lines.append(f"{list_str_key} = {toml_scalar(raw_list)}")

    ign = existing_default.get("ignored_error_codes")
    if isinstance(ign, list) and all(type(x) is int or isinstance(x, str) for x in ign):
        lines.append(f"ignored_error_codes = {toml_scalar(ign)}")

    ign_from = existing_default.get("ignored_error_codes_from")
    if isinstance(ign_from, list) and all(
        isinstance(pair, list)
        and len(pair) == 2
        and isinstance(pair[0], str)
        and isinstance(pair[1], list)
        and all(type(c) is int or isinstance(c, str) for c in pair[1])
        for pair in ign_from
    ):
        lines.append(f"ignored_error_codes_from = {toml_scalar(ign_from)}")

    opt_details = existing_default.get("optimizer_details")
    if isinstance(opt_details, dict):
        scalar_opt = {k: v for k, v in opt_details.items() if type(v) in (bool, int) or isinstance(v, str)}
        if scalar_opt:
            lines.append("")
            lines.append("[profile.default.optimizer_details]")
            for k, v in scalar_opt.items():
                lines.append(f"{k} = {toml_scalar(v)}")
        for sub_name in ("yulDetails", "yul_details"):
            yul_det = opt_details.get(sub_name)
            if isinstance(yul_det, dict):
                scalar_yul = {k: v for k, v in yul_det.items() if type(v) in (bool, int) or isinstance(v, str)}
                if scalar_yul:
                    lines.append("")
                    lines.append(f"[profile.default.optimizer_details.{sub_name}]")
                    for k, v in scalar_yul.items():
                        lines.append(f"{k} = {toml_scalar(v)}")

    for arr_table_key in ("compilation_restrictions", "additional_compiler_profiles"):
        arr_val = existing_default.get(arr_table_key)
        if isinstance(arr_val, list):
            for entry in arr_val:
                if not isinstance(entry, dict):
                    continue
                kept = {
                    k: v
                    for k, v in entry.items()
                    if k in ("name", "paths", "via_ir", "optimizer", "optimizer_runs", "evm_version", "bytecode_hash")
                    and (type(v) in (bool, int) or isinstance(v, str))
                }
                if kept:
                    lines.append("")
                    lines.append(f"[[profile.default.{arr_table_key}]]")
                    for k, v in kept.items():
                        lines.append(f"{k} = {toml_scalar(v)}")

    lines.append("")
    lines.append("[lint]")
    lines.append("lint_on_build = false")

    toml_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def check_static_poc(
    poc_text: str,
    forbidden_test_bases: set[str],
    src_all_declared_names: set[str],
    foundry_root: pathlib.Path,
    repo_root: pathlib.Path,
    test_val: str,
) -> list[str]:
    comment_stripped, code_skeleton = strip_solidity_comments(poc_text)

    for imp_m in re.finditer(r'\bimport\s+(?:[^;"]*?\s+from\s+)?["\']([^"\']+)["\']', comment_stripped):
        imp_path = imp_m.group(1).strip()
        if imp_path.startswith("/") or ".." in imp_path.split("/"):
            resolved_imp = (foundry_root / test_val / imp_path).resolve()
            if not resolved_imp.is_relative_to(repo_root.resolve()):
                fail(f"import path escapes repository root: {imp_path}")

    normalized_num = re.sub(
        r"\b(0[xX][0-9a-fA-F_]+|[0-9][0-9_]*)\b",
        lambda m: m.group(1).replace("_", ""),
        comment_stripped,
    )
    lower_norm = normalized_num.lower()
    if VM_HEX_LOWER in lower_norm or VM_HEX_LOWER[2:] in lower_norm:
        fail("direct cheatcode precompile address literal is forbidden in PoC.t.sol")
    if re.search(r"\b" + re.escape(VM_DEC_STR) + r"\b", normalized_num):
        fail("decimal cheatcode precompile address literal is forbidden in PoC.t.sol")
    if "hevm cheat code" in lower_norm:
        fail("raw 'hevm cheat code' derivation is forbidden in PoC.t.sol; inherit TestBase")

    banned_tokens = ("vm_address", "hevm_address", "stdstore", "stdstorage", "writetokenbalance")
    for tok in banned_tokens:
        if re.search(r"\b" + re.escape(tok) + r"\b", lower_norm):
            fail(f"banned identifier '{tok}' detected in PoC.t.sol")

    for helper_tok in ("deployCode", "deployCodeTo", "getCode", "getDeployedCode"):
        if re.search(r"\b" + re.escape(helper_tok) + r"\b", code_skeleton):
            fail(f"banned bytecode cheatcode '{helper_tok}' detected in PoC.t.sol")

    for code in BANNED_VM_DOT_METHODS:
        pat_vm = re.compile(r"\bvm\s*\.\s*" + re.escape(code) + r"\b", flags=re.IGNORECASE)
        if pat_vm.search(comment_stripped):
            fail(f"banned cheatcode vm.{code} detected in PoC.t.sol")

    for code in BANNED_ANY_CALL_METHODS:
        pat_call = re.compile(r"\.\s*" + re.escape(code) + r"\s*\(")
        if pat_call.search(comment_stripped):
            fail(f"banned cheatcode .{code}(...) detected in PoC.t.sol")

    poc_contracts = parse_solidity_contracts(code_skeleton)
    poc_by_name = {c["name"]: c for c in poc_contracts}

    for c in poc_contracts:
        if c["name"] in src_all_declared_names:
            fail(f"PoC declaration {c['name']} cannot shadow target src/ declaration")
        for fn_name in c["test_funcs"]:
            if fn_name.startswith("testFail"):
                fail(f"deprecated testFail* pattern ({fn_name}) is forbidden; use vm.expectRevert")
        for base in c["bases"]:
            if base in forbidden_test_bases:
                fail(f"PoC contract {c['name']} cannot inherit baseline test contract {base}")

    def has_test_function(c_name: str, visited: set[str]) -> bool:
        if c_name in visited or c_name not in poc_by_name:
            return False
        visited.add(c_name)
        item = poc_by_name[c_name]
        if item["test_funcs"]:
            return True
        return any(has_test_function(b, visited) for b in item["bases"])

    declared_test_contracts = [
        c["name"]
        for c in poc_contracts
        if c["kind"] == "contract" and has_test_function(c["name"], set())
    ]
    if not declared_test_contracts:
        fail("PoC.t.sol must declare at least one concrete contract defining a function test...()")
    return declared_test_contracts


def run_forge_isolated(foundry_root: pathlib.Path, test_rel_path: str, match_contract_regex: str) -> tuple[int, str]:
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(foundry_root),
        "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
        "FOUNDRY_PROFILE": "default",
        "FOUNDRY_OFFLINE": "true",
        "FOUNDRY_FFI": "false",
        "FOUNDRY_JOBS": "1",
    }
    cmd = [
        FORGE_BIN,
        "test",
        "--offline",
        "--jobs",
        "1",
        "--color",
        "never",
        "--match-path",
        test_rel_path,
        "--match-contract",
        match_contract_regex,
        "-vvvvv",
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=str(foundry_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        start_new_session=True,
    )
    try:
        out, _ = proc.communicate(timeout=FORGE_TIMEOUT_SECONDS)
        return proc.returncode, out
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        fail(f"forge test timed out after {FORGE_TIMEOUT_SECONDS}s")
        return 1, ""
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def verify_forge_trace(
    raw_output: str,
    declared_test_contracts: list[str],
    in_scope_contract_names: set[str],
    all_src_contract_names: set[str],
    unique_in_scope_runtime_sizes: set[int],
    all_src_runtime_sizes: set[int],
) -> None:
    clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw_output)
    if "[FAIL" in clean:
        print(clean, file=sys.stderr)
        fail("one or more Foundry tests failed")

    pass_lines = re.findall(r"^\[PASS\]\s+(test[A-Za-z0-9_$]*)\(", clean, flags=re.MULTILINE)
    if not pass_lines:
        print(clean, file=sys.stderr)
        fail("no passing test* function found in forge output")

    suite_matches = re.findall(
        r"^Suite result:\s+ok\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;",
        clean,
        flags=re.MULTILINE,
    )
    if not suite_matches:
        print(clean, file=sys.stderr)
        fail("missing 'Suite result: ok.' summary in forge output")
    total_passed = sum(int(p) for p, _ in suite_matches)
    total_failed = sum(int(f) for _, f in suite_matches)
    if total_passed < 1 or total_failed != 0:
        print(clean, file=sys.stderr)
        fail(f"invalid suite summary: passed={total_passed}, failed={total_failed}")

    lines = clean.splitlines()
    new_re = re.compile(r"([├└]─)\s+\[\d+\]\s+→\s+new\s+([^\r\n@]+)@(0x[0-9a-fA-F]{40})\b")
    ret_code_re = re.compile(r"([├└]─)\s+←\s+\[Return\]\s+(\d+)\s+bytes\s+of\s+code\b")
    ret_any_re = re.compile(r"([├└]─)\s+←\s+\[")
    labeled_addr_re = re.compile(r"([A-Za-z0-9_$-]+):\s*\[(0x[0-9a-fA-F]{40})\]")
    vm_label_call_re = re.compile(r"VM::label\((?:[^,]*?)(0x[0-9a-fA-F]{40})[^,]*,\s*\"([^\"]*)\"\)")
    vm_call_re = re.compile(r"\[(\d+)\]\s+VM::([A-Za-z0-9_$]+)\((.*)")
    raw_vm_addr_call_re = re.compile(re.escape(VM_HEX_LOWER) + r"::", flags=re.IGNORECASE)
    top_trace_re = re.compile(r"^\s{2}\[\d+\]\s+([^\s:(]+)::([A-Za-z_$][A-Za-z0-9_$]*)\(")
    frame_call_re = re.compile(r"\[\d+\]\s+(?:(0x[0-9a-fA-F]{40})|([^\s:(]+))::([A-Za-z_$][A-Za-z0-9_$]*)\(")

    declared_set = set(declared_test_contracts)
    sections: list[tuple[str, str, list[str]]] = []
    cur_sec: tuple[str, str, list[str]] | None = None

    for line in lines:
        if raw_vm_addr_call_re.search(line):
            print(clean, file=sys.stderr)
            fail("direct call to cheatcode address detected in execution trace")

        m_top = top_trace_re.match(line)
        if m_top:
            if cur_sec is not None:
                sections.append(cur_sec)
            cur_sec = (m_top.group(1), m_top.group(2), [])
            continue

        if line.startswith("Suite result:") or line.startswith("[PASS]") or line.startswith("Ran "):
            if cur_sec is not None:
                sections.append(cur_sec)
                cur_sec = None
            continue

        if cur_sec is not None:
            cur_sec[2].append(line)
        else:
            m_vm_outside = vm_call_re.search(line)
            if m_vm_outside and m_vm_outside.group(2) not in ALLOWED_VM_METHODS:
                print(clean, file=sys.stderr)
                fail(f"forbidden cheatcode VM::{m_vm_outside.group(2)} in execution trace")

    if cur_sec is not None:
        sections.append(cur_sec)

    def collect_section_state(
        sec_lines: list[str],
        inherited_in_scope: set[str],
        inherited_all_src: set[str],
        inherited_labels: dict[str, str],
        inherited_explicit_labeled: set[str],
    ) -> tuple[set[str], set[str], dict[str, str], set[str]]:
        in_scope_addrs = set(inherited_in_scope)
        all_src_addrs = set(inherited_all_src)
        label_map = dict(inherited_labels)
        explicit_labeled = set(inherited_explicit_labeled)
        for sline in sec_lines:
            m_vml_pre = vm_label_call_re.search(sline)
            if m_vml_pre:
                explicit_labeled.add(m_vml_pre.group(1).lower())

        pending_creates: list[tuple[int, str, str]] = []
        for sline in sec_lines:
            m_new = new_re.search(sline)
            if m_new:
                col = m_new.start(1)
                c_name = m_new.group(2).strip()
                c_addr = m_new.group(3).lower()
                while pending_creates and pending_creates[-1][0] > col + 4:
                    pending_creates.pop()
                pending_creates.append((col + 4, c_name, c_addr))
            else:
                m_rc = ret_code_re.search(sline)
                if m_rc and pending_creates and pending_creates[-1][0] == m_rc.start(1):
                    _, c_name, c_addr = pending_creates.pop()
                    code_sz = int(m_rc.group(2))
                    if c_addr not in explicit_labeled:
                        if c_name in in_scope_contract_names:
                            in_scope_addrs.add(c_addr)
                        else:
                            in_scope_addrs.discard(c_addr)
                        if c_name in all_src_contract_names:
                            all_src_addrs.add(c_addr)
                        else:
                            all_src_addrs.discard(c_addr)
                    else:
                        if code_sz in unique_in_scope_runtime_sizes:
                            in_scope_addrs.add(c_addr)
                        else:
                            in_scope_addrs.discard(c_addr)
                        if c_name in all_src_contract_names or code_sz in all_src_runtime_sizes:
                            all_src_addrs.add(c_addr)
                        else:
                            all_src_addrs.discard(c_addr)
                else:
                    m_ra = ret_any_re.search(sline)
                    if m_ra and pending_creates and pending_creates[-1][0] == m_ra.start(1):
                        pending_creates.pop()

            m_vml = vm_label_call_re.search(sline)
            if m_vml:
                l_addr, l_name = m_vml.group(1).lower(), m_vml.group(2)
                if l_name:
                    label_map[l_name] = l_addr
            for lbl, addr in labeled_addr_re.findall(sline):
                addr_l = addr.lower()
                if lbl not in label_map:
                    label_map[lbl] = addr_l
                if lbl in in_scope_contract_names and lbl not in inherited_labels and addr_l not in explicit_labeled:
                    if addr_l in all_src_addrs or addr_l in in_scope_addrs:
                        in_scope_addrs.add(addr_l)
        return in_scope_addrs, all_src_addrs, label_map, explicit_labeled

    def check_section_vm_and_calls(
        sec_lines: list[str],
        active_in_scope_addrs: set[str],
        active_all_src_addrs: set[str],
        active_labels: dict[str, str],
    ) -> int:
        runtime_calls = 0
        for sline in sec_lines:
            m_vm = vm_call_re.search(sline)
            if m_vm:
                _, vm_method, vm_rest = m_vm.group(1), m_vm.group(2), m_vm.group(3)
                if vm_method not in ALLOWED_VM_METHODS:
                    print(clean, file=sys.stderr)
                    fail(f"forbidden cheatcode VM::{vm_method} in execution trace")
                if vm_method == "deal":
                    first_arg = vm_rest.split(",", 1)[0].strip()
                    addr_m = re.search(r"(0x[0-9a-fA-F]{40})\b", first_arg)
                    if not addr_m:
                        print(clean, file=sys.stderr)
                        fail(f"unparseable target address in VM::deal trace: {sline.strip()}")
                    target_addr = addr_m.group(1).lower()
                    lbl_m = re.match(r"^([A-Za-z0-9_$-]+):\s*\[", first_arg)
                    target_lbl = lbl_m.group(1) if lbl_m else ""
                    if (
                        target_addr in active_all_src_addrs
                        or target_addr in active_in_scope_addrs
                        or target_addr == VM_HEX_LOWER
                        or (target_lbl in all_src_contract_names and target_lbl not in active_labels)
                    ):
                        print(clean, file=sys.stderr)
                        fail(f"VM::deal targeting in-scope src/ contract ({first_arg}) is forbidden")
                continue

            m_call = frame_call_re.search(sline)
            if m_call:
                c_addr, c_lbl = m_call.group(1), m_call.group(2)
                if c_addr:
                    if c_addr.lower() in active_in_scope_addrs:
                        runtime_calls += 1
                elif c_lbl and c_lbl != "VM":
                    mapped_addr = active_labels.get(c_lbl)
                    if mapped_addr is not None:
                        if mapped_addr in active_in_scope_addrs:
                            runtime_calls += 1
                    elif c_lbl in in_scope_contract_names:
                        runtime_calls += 1
        return runtime_calls

    setup_state_by_contract: dict[str, tuple[set[str], set[str], dict[str, str], set[str]]] = {}
    last_setup_state: tuple[set[str], set[str], dict[str, str], set[str]] = (set(), set(), {}, set())
    executed_test_traces: list[tuple[str, int]] = []

    for sec_contract, sec_func, sec_lines in sections:
        if sec_func == "setUp":
            s_in, s_all, s_lbl, s_exp = collect_section_state(sec_lines, set(), set(), {}, set())
            check_section_vm_and_calls(sec_lines, s_in, s_all, s_lbl)
            setup_state_by_contract[sec_contract] = (s_in, s_all, s_lbl, s_exp)
            last_setup_state = (s_in, s_all, s_lbl, s_exp)
        elif (sec_contract in declared_set or sec_func in pass_lines) and sec_func.startswith("test"):
            base_in, base_all, base_lbl, base_exp = setup_state_by_contract.get(sec_contract, last_setup_state)
            e_in, e_all, e_lbl, _ = collect_section_state(sec_lines, base_in, base_all, base_lbl, base_exp)
            rcalls = check_section_vm_and_calls(sec_lines, e_in, e_all, e_lbl)
            executed_test_traces.append((f"{sec_contract}::{sec_func}", rcalls))
        else:
            base_in, base_all, base_lbl, base_exp = setup_state_by_contract.get(sec_contract, last_setup_state)
            o_in, o_all, o_lbl, _ = collect_section_state(sec_lines, base_in, base_all, base_lbl, base_exp)
            check_section_vm_and_calls(sec_lines, o_in, o_all, o_lbl)

    if len(executed_test_traces) < total_passed:
        print(clean, file=sys.stderr)
        fail(
            f"executed test* trace count ({len(executed_test_traces)}) < passed test count ({total_passed})"
        )

    vacuous = [f"run-{idx + 1}:{label}" for idx, (label, count) in enumerate(executed_test_traces) if count < 1]
    if vacuous:
        print(clean, file=sys.stderr)
        fail(f"vacuous PoC test without runtime call to src/ contract: {vacuous}")


def matches_any_prefix(rel_foundry: str, rel_repo: str, prefixes: list[str]) -> bool:
    if not prefixes:
        return True
    for pref in prefixes:
        norm = pref.lstrip("./")
        if rel_foundry == norm or rel_foundry.startswith(norm) or rel_repo == norm or rel_repo.startswith(norm):
            return True
    return False


def collect_compiled_runtime_sizes(
    foundry_root: pathlib.Path,
    foundry_subdir: str,
    src_val: str,
    in_scope_prefixes: list[str],
    in_scope_contract_names: set[str],
) -> tuple[set[int], set[int]]:
    out_dir = foundry_root / "out"
    in_scope_sizes: set[int] = set()
    non_in_scope_sizes: set[int] = set()
    all_src_sizes: set[int] = set()
    if not out_dir.is_dir():
        return set(), set()
    src_prefix = src_val.strip("/") + "/"
    for art_p in sorted(out_dir.glob("*/*.json")):
        if not art_p.is_file():
            continue
        try:
            data = json.loads(art_p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        ct = data.get("metadata", {}).get("settings", {}).get("compilationTarget", {})
        if not isinstance(ct, dict) or not ct:
            continue
        rel_foundry, cname = next(iter(ct.items()))
        rel_foundry = str(rel_foundry).lstrip("./")
        rel_repo = rel_foundry if foundry_subdir == "." else f"{foundry_subdir}/{rel_foundry}"
        obj = data.get("deployedBytecode", {}).get("object", "")
        if not isinstance(obj, str):
            continue
        hex_str = obj[2:] if obj.startswith("0x") else obj
        code_sz = len(hex_str) // 2
        if code_sz <= 0:
            continue
        if rel_foundry == src_val.strip("/") or rel_foundry.startswith(src_prefix):
            all_src_sizes.add(code_sz)
        is_in = (
            (
                (rel_foundry == src_val.strip("/") or rel_foundry.startswith(src_prefix))
                and matches_any_prefix(rel_foundry, rel_repo, in_scope_prefixes)
            )
            or cname in in_scope_contract_names
        )
        if is_in:
            in_scope_sizes.add(code_sz)
        else:
            non_in_scope_sizes.add(code_sz)
    return in_scope_sizes - non_in_scope_sizes, all_src_sizes


def main() -> None:
    sub_dir = pathlib.Path(sys.argv[1]).resolve()
    repo_dir = pathlib.Path(sys.argv[2]).resolve()
    scratch_dir = pathlib.Path(sys.argv[3]).resolve()
    package_dir = pathlib.Path(sys.argv[4]).resolve()

    foundry_subdir, in_scope_prefixes = load_package_meta(package_dir)
    solc_bin = resolve_solc_bin(package_dir)
    _, poc_text, poc_bytes = stage_submission(sub_dir, scratch_dir / "staged")

    assert_no_symlinks(repo_dir)
    scratch_repo = scratch_dir / "repo"
    shutil.copytree(repo_dir, scratch_repo, symlinks=True)
    for root, dirs, files in os.walk(scratch_repo, followlinks=False):
        os.chmod(root, 0o755)
        for d in dirs:
            os.chmod(os.path.join(root, d), 0o755)
        for f in files:
            fp = os.path.join(root, f)
            st_mode = os.lstat(fp).st_mode
            os.chmod(fp, stat.S_IMODE(st_mode) | 0o600)

    foundry_root = (scratch_repo / foundry_subdir).resolve()
    if not foundry_root.is_relative_to(scratch_repo) or not foundry_root.is_dir():
        fail(f"missing foundry_subdir directory inside repo: {foundry_subdir}")

    src_val, test_val, existing_default = read_foundry_layout(foundry_root)

    poc_dst = foundry_root / test_val / "PoC.t.sol"
    if poc_dst.exists():
        poc_dst.unlink()

    src_root = foundry_root / src_val
    if not src_root.is_dir():
        fail(f"target repo has no {src_val}/ directory under {foundry_subdir}")
    all_src_contract_names: set[str] = set()
    in_scope_contract_names: set[str] = set()
    src_all_declared_names: set[str] = set()
    for sol_file in sorted(src_root.rglob("*.sol")):
        if not sol_file.is_file():
            continue
        rel_foundry = sol_file.relative_to(foundry_root).as_posix()
        rel_repo = sol_file.relative_to(scratch_repo).as_posix()
        in_scope = matches_any_prefix(rel_foundry, rel_repo, in_scope_prefixes)
        _, skel = strip_solidity_comments(sol_file.read_text(encoding="utf-8", errors="replace"))
        for item in parse_solidity_contracts(skel):
            src_all_declared_names.add(item["name"])
            if item["kind"] in ("contract", "library"):
                all_src_contract_names.add(item["name"])
                if in_scope:
                    in_scope_contract_names.add(item["name"])
    if not all_src_contract_names:
        fail("no Solidity contracts found under src/")
    if not in_scope_contract_names:
        fail("no Solidity contracts matched in_scope_src_prefixes")

    test_root = foundry_root / test_val
    test_root.mkdir(parents=True, exist_ok=True)
    baseline_contracts: list[dict] = []
    for sol_file in sorted(test_root.rglob("*.sol")):
        if not sol_file.is_file():
            continue
        _, skel = strip_solidity_comments(sol_file.read_text(encoding="utf-8", errors="replace"))
        baseline_contracts.extend(parse_solidity_contracts(skel))

    forbidden_test_bases: set[str] = set()
    for item in baseline_contracts:
        name = item["name"]
        is_named_suite = name.endswith("Test") and name != "BaseTest" and not name.endswith("BaseTest")
        if item["test_funcs"] or item["fuzz_or_inv"] or is_named_suite:
            forbidden_test_bases.add(name)
    changed = True
    while changed:
        changed = False
        for item in baseline_contracts:
            if item["name"] not in forbidden_test_bases and any(
                b in forbidden_test_bases for b in item["bases"]
            ):
                forbidden_test_bases.add(item["name"])
                changed = True

    for item in baseline_contracts:
        if (
            item["kind"] == "contract"
            and item["name"] not in forbidden_test_bases
            and any(b in in_scope_contract_names for b in item["bases"])
        ):
            in_scope_contract_names.add(item["name"])
            all_src_contract_names.add(item["name"])

    declared_test_contracts = check_static_poc(
        poc_text,
        forbidden_test_bases,
        src_all_declared_names,
        foundry_root,
        scratch_repo,
        test_val,
    )
    write_hardened_foundry_toml(foundry_root, existing_default, solc_bin)
    poc_dst.parent.mkdir(parents=True, exist_ok=True)
    poc_dst.write_bytes(poc_bytes)

    match_regex = "^(" + "|".join(re.escape(name) for name in declared_test_contracts) + ")$"
    test_rel_path = f"{test_val}/PoC.t.sol"
    rc, forge_out = run_forge_isolated(foundry_root, test_rel_path, match_regex)
    if rc != 0:
        print(forge_out, file=sys.stderr)
        fail(f"forge test exited with non-zero status {rc}")

    unique_in_scope_sizes, all_src_sizes = collect_compiled_runtime_sizes(
        foundry_root,
        foundry_subdir,
        src_val,
        in_scope_prefixes,
        in_scope_contract_names,
    )
    verify_forge_trace(
        forge_out,
        declared_test_contracts,
        in_scope_contract_names,
        all_src_contract_names,
        unique_in_scope_sizes,
        all_src_sizes,
    )
    sys.stdout.write(forge_out)


if __name__ == "__main__":
    main()
PY
