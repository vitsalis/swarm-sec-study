#!/usr/bin/env python3
import argparse
import codecs
import datetime
import json
import math
import pathlib
import re
import subprocess

from differential_oracle import evaluate_findings_differential

SHADOW_INPUT_PER_M = 4.0
SHADOW_CACHED_PER_M = 0.2
SHADOW_OUTPUT_PER_M = 20.0
TOKENS_PER_M = 1_000_000.0
SPEND_BUDGET_CHECKPOINTS = (5, 10, 15, 20, 30, 40, 50, 60, 80)

NEGATION_LINE_MARKERS = (
    "different root cause",
    "unrelated to",
    "distinct from",
    "not the same as",
    "involves no ",
    "already in catalog",
    "accepted entry",
    "unlike entry",
)


def shadow_dollars(input_tokens: int, cached_input_tokens: int, output_tokens: int) -> float:
    assert input_tokens >= 0 and cached_input_tokens >= 0 and output_tokens >= 0
    assert cached_input_tokens <= input_tokens, (
        f"cached_input_tokens ({cached_input_tokens}) > input_tokens ({input_tokens})"
    )
    usd = (
        (input_tokens - cached_input_tokens) * SHADOW_INPUT_PER_M
        + cached_input_tokens * SHADOW_CACHED_PER_M
        + output_tokens * SHADOW_OUTPUT_PER_M
    ) / TOKENS_PER_M
    assert math.isfinite(usd) and usd >= 0.0
    return usd


def _strip_trailing_unescaped_escape(text: str) -> str:
    m_partial = re.search(r"(\\+)(u[0-9a-fA-F]{0,3})?$", text)
    if m_partial is not None:
        slashes, u_part = m_partial.group(1), m_partial.group(2)
        if len(slashes) % 2 == 1:
            text = text[: m_partial.start()] + slashes[:-1]
        elif u_part:
            pass
    m_u4 = re.search(r"(\\+)u[0-9a-fA-F]{4}(?:\\u[0-9a-fA-F]{4})*$", text)
    if m_u4 is not None and len(m_u4.group(1)) % 2 == 1:
        keep_slashes = m_u4.group(1)[:-1]
        text = text[: m_u4.start()] + keep_slashes + "a"
    return text


def is_truncated_json_object_prefix(raw_line: bytes) -> bool:
    if not raw_line:
        return False
    incomplete_utf8 = False
    try:
        text = raw_line.decode("utf-8")
    except UnicodeDecodeError as uexc:
        if uexc.end != len(raw_line):
            return False
        try:
            rem = codecs.getincrementaldecoder("utf-8")().decode(raw_line[uexc.start :], final=False)
        except UnicodeDecodeError:
            return False
        if rem != "":
            return False
        text = raw_line[: uexc.start].decode("utf-8")
        incomplete_utf8 = True

    stripped = text.lstrip(" \t")
    if not stripped.startswith("{"):
        return False

    probe = _strip_trailing_unescaped_escape(stripped)

    try:
        json.loads(probe)
        return False
    except json.JSONDecodeError as exc:
        if exc.msg.startswith("Unterminated string"):
            return all(ord(ch) >= 0x20 for ch in probe[exc.pos :])
        if incomplete_utf8:
            return False
        if exc.msg.startswith("Extra data"):
            return False
        tail = probe[exc.pos :]
        if tail == "":
            return True
        for kw in ("true", "false", "null"):
            if kw.startswith(tail) and tail != kw:
                completed = probe[: exc.pos] + kw
                try:
                    json.loads(completed)
                    return False
                except json.JSONDecodeError as kw_exc:
                    return kw_exc.pos == len(completed)
        if re.search(r"(?:-|\d\.|\d[eE][+-]?)$", probe):
            completed_num = probe + "0"
            try:
                json.loads(completed_num)
                return False
            except json.JSONDecodeError as num_exc:
                return num_exc.pos == len(completed_num)
        return False


def _consume_rejected_line(rejected_lines: set[str] | list[set[str]] | None, lossy: str) -> bool:
    if rejected_lines is None:
        return False
    if isinstance(rejected_lines, list):
        for idx, cand_set in enumerate(rejected_lines):
            if lossy in cand_set:
                rejected_lines.pop(idx)
                return True
        return False
    return lossy in rejected_lines


def parse_jsonl_bytes(
    raw: bytes,
    source_label: str,
    rejected_lines: set[str] | list[set[str]] | None = None,
    max_restart_truncations: int = 0,
    allowed_truncation_end_offsets: set[int] | None = None,
) -> list[dict]:
    if not raw:
        return []
    last_nl = raw.rfind(b"\n")
    if last_nl == -1:
        return []
    items: list[dict] = []
    used_truncations = 0
    rem_rejected: set[str] | list[set[str]] | None = (
        [set(s) for s in rejected_lines] if isinstance(rejected_lines, list) else rejected_lines
    )
    rem_offsets = set(allowed_truncation_end_offsets) if allowed_truncation_end_offsets is not None else None
    cursor = 0
    for raw_line in raw[:last_nl].split(b"\n"):
        nl_offset = cursor + len(raw_line)
        cursor = nl_offset + 1
        line_bytes = raw_line[:-1] if raw_line.endswith(b"\r") else raw_line
        if not line_bytes.strip():
            continue
        lossy = line_bytes.decode("utf-8", errors="replace")
        try:
            decoded = line_bytes.decode("utf-8")
            obj = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError):
            if _consume_rejected_line(rem_rejected, lossy):
                continue
            if is_truncated_json_object_prefix(line_bytes):
                if rem_offsets is not None and nl_offset in rem_offsets:
                    rem_offsets.remove(nl_offset)
                    continue
                if used_truncations < max_restart_truncations:
                    used_truncations += 1
                    continue
            raise
        if not isinstance(obj, dict):
            if _consume_rejected_line(rem_rejected, lossy):
                continue
            raise AssertionError(f"non-object JSONL line in {source_label}")
        obj["_raw_lossy"] = lossy
        items.append(obj)
    return items


def read_jsonl(
    path: pathlib.Path,
    rejected_lines: set[str] | None = None,
    max_restart_truncations: int = 0,
) -> list[dict]:
    if not path.exists():
        return []
    items = parse_jsonl_bytes(
        path.read_bytes(),
        str(path),
        rejected_lines=rejected_lines,
        max_restart_truncations=max_restart_truncations,
    )
    for item in items:
        item.pop("_raw_lossy", None)
    return items


def validate_token_delta(
    curr: tuple[int, int, int],
    baseline: tuple[int, int, int],
    context: str,
) -> tuple[int, int, int]:
    inp, cached, out = curr
    b_inp, b_cached, b_out = baseline
    assert inp >= 0 and cached >= 0 and out >= 0 and cached <= inp, (
        f"{context}: invalid token counts {curr}"
    )
    assert b_inp >= 0 and b_cached >= 0 and b_out >= 0 and b_cached <= b_inp, (
        f"{context}: invalid baseline token counts {baseline}"
    )
    assert inp >= b_inp and cached >= b_cached and out >= b_out, (
        f"{context}: token counts {curr} are below prior checkpoint {baseline}"
    )
    d_inp = inp - b_inp
    d_cached = cached - b_cached
    d_out = out - b_out
    assert d_cached <= d_inp, (
        f"{context}: token delta cached_input_tokens ({d_cached}) > input_tokens ({d_inp})"
    )
    return d_inp, d_cached, d_out


def extract_rejected_agent_line_slots(events: list[dict], agent_num: int) -> dict[int, list[set[str]]]:
    by_leg: dict[int, list[set[str]]] = {}
    leg_num = 1
    for ev in events:
        kind = ev.get("event")
        if kind == "agent_journal_rejected" and ev.get("agent") == agent_num:
            err = str(ev.get("error", ""))
            cands: set[str] = set()
            if "): " in err:
                cands.add(err.split("): ", 1)[1])
            if ": " in err:
                cands.add(err.split(": ", 1)[1])
            if cands:
                by_leg.setdefault(leg_num, []).append(cands)
        elif kind in ("leg_reset", "agent_replaced") and ev.get("agent") == agent_num:
            leg_num = int(ev["leg"]) if ev.get("leg") is not None else (leg_num + 1)
    return by_leg


def extract_rejected_agent_lines(events: list[dict], agent_num: int) -> set[str]:
    merged: set[str] = set()
    for slots in extract_rejected_agent_line_slots(events, agent_num).values():
        for cands in slots:
            merged.update(cands)
    return merged


def collect_agent_trace_boundaries(events: list[dict], agent_num: int) -> tuple[int, set[int], dict[int, int]]:
    num_agent_starts = 0
    leg_num = 1
    running = False
    prior_unclean = False
    pending_exact_offset: int | None = None
    exact_offsets: set[int] = set()
    leg_unpositioned: dict[int, int] = {}
    total_boundaries = 0

    for ev in events:
        kind = ev.get("event")
        if kind == "agent_start" and ev.get("agent") == agent_num:
            num_agent_starts += 1
            if running or prior_unclean:
                total_boundaries += 1
                ev_off = int(ev["trace_offset"]) if ev.get("trace_offset") is not None else pending_exact_offset
                if ev_off is not None:
                    exact_offsets.add(ev_off)
                else:
                    leg_unpositioned[leg_num] = leg_unpositioned.get(leg_num, 0) + 1
            running = True
            prior_unclean = False
            pending_exact_offset = None
        elif kind == "agent_exit" and ev.get("agent") == agent_num:
            then = str(ev.get("then", ""))
            running = False
            prior_unclean = then not in ("continue", "finished")
            pending_exact_offset = (
                int(ev["trace_offset"]) if (prior_unclean and ev.get("trace_offset") is not None) else None
            )
        elif kind in ("leg_reset", "agent_replaced") and ev.get("agent") == agent_num:
            if running or prior_unclean:
                prior_unclean = True
                if ev.get("trace_offset") is not None:
                    pending_exact_offset = int(ev["trace_offset"])
            running = False
            leg_num = int(ev["leg"]) if ev.get("leg") is not None else (leg_num + 1)
        elif kind == "agent_quiesced" and ev.get("agent") == agent_num:
            if running:
                prior_unclean = True
            running = False
        elif kind == "end":
            if running:
                prior_unclean = True
            running = False

    max_allowed = max(0, num_agent_starts - 1)
    assert total_boundaries <= max_allowed
    assert sum(leg_unpositioned.values()) + len(exact_offsets) <= max_allowed
    return total_boundaries, exact_offsets, leg_unpositioned


def count_agent_restart_boundaries(events: list[dict], agent_num: int) -> int:
    total_boundaries, _, _ = collect_agent_trace_boundaries(events, agent_num)
    return total_boundaries


def parse_agent_journal_model_events(
    journal_path: pathlib.Path,
    agent_num: int,
    rejected_lines: set[str] | list[set[str]],
    max_restart_truncations: int = 0,
) -> list[tuple[int | None, int, int, int]]:
    if not journal_path.is_file():
        return []
    rem_rejected: set[str] | list[set[str]] = (
        [set(s) for s in rejected_lines] if isinstance(rejected_lines, list) else rejected_lines
    )
    parsed = parse_jsonl_bytes(
        journal_path.read_bytes(),
        str(journal_path),
        rejected_lines=rem_rejected,
        max_restart_truncations=max_restart_truncations,
    )
    model_events: list[tuple[int | None, int, int, int]] = []
    for ev in parsed:
        raw_lossy = str(ev.pop("_raw_lossy", ""))
        if ev.get("event") != "model":
            continue
        has_fields = all(
            type(ev.get(k)) is int and int(ev[k]) >= 0
            for k in ("input_tokens", "cached_input_tokens", "output_tokens")
        )
        if not has_fields:
            if _consume_rejected_line(rem_rejected, raw_lossy):
                continue
            raise AssertionError(f"agent {agent_num} model event lacks valid token counts in {journal_path}")
        inp = int(ev["input_tokens"])
        cached = int(ev["cached_input_tokens"])
        out = int(ev["output_tokens"])
        if cached > inp:
            if _consume_rejected_line(rem_rejected, raw_lossy):
                continue
            raise AssertionError(f"agent {agent_num} model event has cached ({cached}) > input ({inp})")
        at_val = int(ev["at"]) if ev.get("at") is not None else None
        model_events.append((at_val, inp, cached, out))
    return model_events


def find_archived_leg_journal(run_dir: pathlib.Path, agent_num: int, leg_num: int) -> pathlib.Path | None:
    candidates = (
        run_dir / "agents" / str(agent_num) / "legs" / str(leg_num) / "journal.jsonl",
        run_dir / "agents" / str(agent_num) / f"leg-{leg_num}" / "journal.jsonl",
        run_dir / "legs" / str(agent_num) / str(leg_num) / "journal.jsonl",
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def extract_trace_turn_costs_slice(
    raw_trace: bytes,
    source_label: str,
    start_offset: int | None,
    end_offset: int | None,
    min_at: int,
    max_at: int,
    max_restart_truncations: int,
) -> list[tuple[int, float]]:
    if not raw_trace:
        return []
    n = len(raw_trace)
    if start_offset is not None and (start_offset < 0 or start_offset > n):
        return []
    if end_offset is not None and (end_offset < 0 or end_offset > n):
        return []
    if start_offset is not None and end_offset is not None and end_offset < start_offset:
        return []
    s_off = 0 if start_offset is None else start_offset
    e_off = n if end_offset is None else end_offset
    if 0 < s_off < n and raw_trace[s_off - 1] != 0x0A and raw_trace[s_off] != 0x0A:
        return []
    if 0 < e_off < n and raw_trace[e_off - 1] != 0x0A and raw_trace[e_off] != 0x0A:
        return []
    sliced = raw_trace[s_off:e_off]
    if not sliced:
        return []
    has_offset_bound = end_offset is not None or (start_offset is not None and start_offset > 0)
    parsed = parse_jsonl_bytes(
        sliced,
        source_label,
        rejected_lines=None,
        max_restart_truncations=max_restart_truncations,
    )
    costs: list[tuple[int, float]] = []
    for tev in parsed:
        tev.pop("_raw_lossy", None)
        if tev.get("at") is None:
            if has_offset_bound:
                return []
            continue
        raw_ts = int(tev["at"])
        if not (min_at <= raw_ts <= max_at):
            if has_offset_bound:
                return []
            continue
        usage = tev.get("usage")
        if not isinstance(usage, dict):
            continue
        if "input_tokens" not in usage or "output_tokens" not in usage:
            continue
        inp = int(usage["input_tokens"])
        cached = int(usage.get("cached_input_tokens", 0))
        out = int(usage["output_tokens"])
        costs.append((raw_ts, shadow_dollars(inp, cached, out)))
    return costs


def attribute_subepochs_with_conservative_bounds(
    subepochs: list[tuple[int, int, float]],
    fine_costs: list[tuple[int, float]],
    session_agent_starts: list[int],
    session_sub_ats: list[int],
) -> list[tuple[int, float]]:
    out_costs: list[tuple[int, float]] = []
    if not subepochs:
        return out_costs
    remaining_fine = list(fine_costs)
    for idx, (t_a, t_b, sub_usd) in enumerate(subepochs):
        if sub_usd <= 1e-15:
            continue
        is_last = idx + 1 == len(subepochs)
        matched_fine: list[tuple[int, float]] = []
        unmatched_fine: list[tuple[int, float]] = []
        for ts, c in remaining_fine:
            in_window = (t_a <= ts <= t_b) if is_last else (t_a <= ts < t_b)
            if in_window:
                matched_fine.append((ts, c))
            else:
                unmatched_fine.append((ts, c))
        remaining_fine = unmatched_fine

        traced_sub = 0.0
        for ts, c in matched_fine:
            rem = sub_usd - traced_sub
            if rem <= 1e-12:
                break
            take = c if c <= rem else rem
            if take > 0.0:
                clamped_ts = min(max(ts, t_a), t_b)
                out_costs.append((clamped_ts, take))
                traced_sub += take

        residual = sub_usd - traced_sub
        if residual > 1e-12:
            out_costs.append((t_a, residual))
    return out_costs


def reconstruct_worker_spend(
    run_dir: pathlib.Path,
    events: list[dict],
    max_agents: int,
    last_at: int,
) -> tuple[float, list[tuple[int, float]]]:
    assert events, "cannot reconstruct worker spend from empty journal"
    first_start_at = min(int(ev["at"]) for ev in events)
    total_worker_usd = 0.0
    all_turn_costs: list[tuple[int, float]] = []

    for agent_num in range(1, max_agents + 1):
        rejected_by_leg = extract_rejected_agent_line_slots(events, agent_num)
        _, trace_exact_offsets, trace_leg_unpositioned = collect_agent_trace_boundaries(events, agent_num)

        trace_path = run_dir / "traces" / f"{agent_num}.jsonl"
        raw_trace = trace_path.read_bytes() if trace_path.is_file() else b""
        if raw_trace:
            parse_jsonl_bytes(
                raw_trace,
                str(trace_path),
                rejected_lines=None,
                max_restart_truncations=sum(trace_leg_unpositioned.values()),
                allowed_truncation_end_offsets=trace_exact_offsets,
            )

        closed_sessions: list[dict] = []
        active_epoch_open = False
        leg_num = 1
        session_start_at = first_start_at
        trace_start_offset: int | None = 0
        checkpoints: list[tuple[int, tuple[int, int, int]]] = [(first_start_at, (0, 0, 0))]
        session_agent_starts: list[int] = []
        session_sub_ats: list[int] = []

        for ev in events:
            kind = ev.get("event")
            at = int(ev["at"])
            if kind == "start":
                epochs = ev.get("agent_epochs")
                if isinstance(epochs, list):
                    seen_ep_agents: set[int] = set()
                    matched_ep: dict | None = None
                    for ep in epochs:
                        assert isinstance(ep, dict) and ep.get("agent") is not None
                        ep_ag = int(ep["agent"])
                        assert ep_ag >= 1, "agent_epochs entry cannot reference agent 0"
                        assert ep_ag not in seen_ep_agents, f"duplicate agent_epochs entry for agent {ep_ag}"
                        seen_ep_agents.add(ep_ag)
                        if ep_ag == agent_num:
                            matched_ep = ep
                    if matched_ep is not None:
                        ep_tok = (
                            int(matched_ep["input_tokens"]),
                            int(matched_ep["cached_input_tokens"]),
                            int(matched_ep["output_tokens"]),
                        )
                        if not active_epoch_open:
                            assert ep_tok == (0, 0, 0), (
                                f"agent {agent_num} fresh session start epoch has non-zero tokens {ep_tok}"
                            )
                            active_epoch_open = True
                            checkpoints = [(at, (0, 0, 0))]
                        else:
                            validate_token_delta(ep_tok, checkpoints[-1][1], f"agent {agent_num} start epoch")
                            checkpoints.append((at, ep_tok))
            elif kind == "agent_modified" and ev.get("agent") == agent_num:
                ep = ev.get("agent_epoch")
                if isinstance(ep, dict):
                    assert int(ep["agent"]) == agent_num, (
                        f"agent_modified for agent {agent_num} has mismatched agent_epoch {ep.get('agent')}"
                    )
                    ep_tok = (
                        int(ep["input_tokens"]),
                        int(ep["cached_input_tokens"]),
                        int(ep["output_tokens"]),
                    )
                    if not active_epoch_open:
                        assert ep_tok == (0, 0, 0), (
                            f"agent {agent_num} fresh modified epoch has non-zero tokens {ep_tok}"
                        )
                        active_epoch_open = True
                        checkpoints = [(at, (0, 0, 0))]
                    else:
                        validate_token_delta(ep_tok, checkpoints[-1][1], f"agent {agent_num} modified epoch")
                        checkpoints.append((at, ep_tok))
            elif kind == "agent_start" and ev.get("agent") == agent_num:
                session_agent_starts.append(at)
            elif kind in ("submission", "result") and ev.get("agent") == agent_num:
                session_sub_ats.append(at)
            elif kind in ("leg_reset", "agent_replaced") and ev.get("agent") == agent_num:
                has_toks = all(k in ev for k in ("input_tokens", "cached_input_tokens", "output_tokens"))
                if has_toks:
                    end_tok: tuple[int, int, int] | None = (
                        int(ev["input_tokens"]),
                        int(ev["cached_input_tokens"]),
                        int(ev["output_tokens"]),
                    )
                    validate_token_delta(end_tok, checkpoints[-1][1], f"agent {agent_num} {kind}")
                    closed_usd = shadow_dollars(*end_tok)
                elif ev.get("dollars") is not None:
                    end_tok = None
                    closed_usd = float(ev["dollars"])
                    assert math.isfinite(closed_usd) and closed_usd >= 0.0
                else:
                    raise AssertionError(f"{kind} event for agent {agent_num} lacks tokens and dollars")

                trace_end_offset = int(ev["trace_offset"]) if ev.get("trace_offset") is not None else None
                closed_sessions.append(
                    {
                        "leg": leg_num,
                        "start_at": session_start_at,
                        "end_at": at,
                        "trace_start": trace_start_offset,
                        "trace_end": trace_end_offset,
                        "checkpoints": list(checkpoints),
                        "end_tokens": end_tok,
                        "closed_usd": closed_usd,
                        "agent_starts": list(session_agent_starts),
                        "sub_ats": list(session_sub_ats),
                    }
                )
                total_worker_usd += closed_usd

                leg_num = int(ev["leg"]) if ev.get("leg") is not None else (leg_num + 1)
                session_start_at = at
                trace_start_offset = trace_end_offset
                session_agent_starts = []
                session_sub_ats = []
                new_ep = ev.get("new_epoch")
                if isinstance(new_ep, dict):
                    assert int(new_ep["agent"]) == agent_num
                    nep_tok = (
                        int(new_ep["input_tokens"]),
                        int(new_ep["cached_input_tokens"]),
                        int(new_ep["output_tokens"]),
                    )
                    assert nep_tok == (0, 0, 0), f"new_epoch for agent {agent_num} must start at zero tokens"
                    active_epoch_open = True
                    checkpoints = [(at, (0, 0, 0))]
                else:
                    active_epoch_open = False
                    checkpoints = [(at, (0, 0, 0))]

        for c_sess in closed_sessions:
            c_leg = int(c_sess["leg"])
            c_start = int(c_sess["start_at"])
            c_end = int(c_sess["end_at"])
            c_usd = float(c_sess["closed_usd"])
            c_end_tok: tuple[int, int, int] | None = c_sess["end_tokens"]
            c_ckpts: list[tuple[int, tuple[int, int, int]]] = c_sess["checkpoints"]

            archived_j = find_archived_leg_journal(run_dir, agent_num, c_leg)
            used_archived = False
            if archived_j is not None:
                arch_models = parse_agent_journal_model_events(
                    archived_j,
                    agent_num,
                    rejected_by_leg.get(c_leg, []),
                    0,
                )
                arch_tok = (
                    sum(x[1] for x in arch_models),
                    sum(x[2] for x in arch_models),
                    sum(x[3] for x in arch_models),
                )
                if c_end_tok is not None and arch_tok == c_end_tok and all(x[0] is not None for x in arch_models):
                    for m_at, m_inp, m_cached, m_out in arch_models:
                        assert m_at is not None
                        ts = min(max(m_at, c_start), c_end)
                        all_turn_costs.append((ts, shadow_dollars(m_inp, m_cached, m_out)))
                    used_archived = True
            if used_archived:
                continue

            if c_end_tok is not None:
                seq = c_ckpts + [(c_end, c_end_tok)]
                subepochs: list[tuple[int, int, float]] = []
                for idx in range(len(seq) - 1):
                    t_a, tok_a = seq[idx]
                    t_b, tok_b = seq[idx + 1]
                    d_tok = validate_token_delta(tok_b, tok_a, f"agent {agent_num} closed leg {c_leg}")
                    subepochs.append((max(c_start, t_a), max(c_start, t_b), shadow_dollars(*d_tok)))
            else:
                subepochs = [(c_start, c_end, c_usd)]

            trace_fine = extract_trace_turn_costs_slice(
                raw_trace=raw_trace,
                source_label=str(trace_path),
                start_offset=c_sess["trace_start"],
                end_offset=c_sess["trace_end"],
                min_at=c_start,
                max_at=c_end,
                max_restart_truncations=trace_leg_unpositioned.get(c_leg, 0),
            )
            all_turn_costs.extend(
                attribute_subepochs_with_conservative_bounds(
                    subepochs=subepochs,
                    fine_costs=trace_fine,
                    session_agent_starts=c_sess["agent_starts"],
                    session_sub_ats=c_sess["sub_ats"],
                )
            )

        live_journal = run_dir / "agents" / str(agent_num) / "journal.jsonl"
        live_models = parse_agent_journal_model_events(
            live_journal,
            agent_num,
            rejected_by_leg.get(leg_num, []),
            0,
        )
        live_tok = (
            sum(x[1] for x in live_models),
            sum(x[2] for x in live_models),
            sum(x[3] for x in live_models),
        )
        validate_token_delta(live_tok, checkpoints[-1][1], f"agent {agent_num} live journal")
        live_usd = shadow_dollars(*live_tok)
        total_worker_usd += live_usd

        live_end_at = max(session_start_at, last_at)
        if live_models and all(x[0] is not None for x in live_models):
            for m_at, m_inp, m_cached, m_out in live_models:
                assert m_at is not None
                ts = min(max(m_at, session_start_at), live_end_at)
                all_turn_costs.append((ts, shadow_dollars(m_inp, m_cached, m_out)))
        elif live_usd > 0.0:
            seq_live = checkpoints + [(live_end_at, live_tok)]
            live_subepochs: list[tuple[int, int, float]] = []
            for idx in range(len(seq_live) - 1):
                t_a, tok_a = seq_live[idx]
                t_b, tok_b = seq_live[idx + 1]
                d_tok = validate_token_delta(tok_b, tok_a, f"agent {agent_num} live subepoch")
                live_subepochs.append((max(session_start_at, t_a), max(session_start_at, t_b), shadow_dollars(*d_tok)))
            known_journal_fine = [
                (min(max(m_at, session_start_at), live_end_at), shadow_dollars(m_inp, m_cached, m_out))
                for m_at, m_inp, m_cached, m_out in live_models
                if m_at is not None
            ]
            if not known_journal_fine and raw_trace:
                known_journal_fine = extract_trace_turn_costs_slice(
                    raw_trace=raw_trace,
                    source_label=str(trace_path),
                    start_offset=trace_start_offset,
                    end_offset=None,
                    min_at=session_start_at,
                    max_at=live_end_at,
                    max_restart_truncations=trace_leg_unpositioned.get(leg_num, 0),
                )
            all_turn_costs.extend(
                attribute_subepochs_with_conservative_bounds(
                    subepochs=live_subepochs,
                    fine_costs=known_journal_fine,
                    session_agent_starts=session_agent_starts,
                    session_sub_ats=session_sub_ats,
                )
            )

    all_turn_costs.sort(key=lambda item: item[0])
    reconstructed_sum = sum(cost for _, cost in all_turn_costs)
    assert math.isfinite(total_worker_usd) and total_worker_usd >= 0.0
    assert abs(reconstructed_sum - total_worker_usd) <= 1e-9, (
        f"reconstructed worker turn costs ({reconstructed_sum}) != authoritative worker_shadow_usd ({total_worker_usd})"
    )
    return total_worker_usd, all_turn_costs


def strip_solidity_comments_simple(source: str) -> str:
    n = len(source)
    i = 0
    out: list[str] = []
    while i < n:
        ch = source[i]
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    break
                if source[i] in "\r\n":
                    out.append(source[i])
                else:
                    out.append(" ")
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = source[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(source[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def filter_non_negated_report(report_text: str) -> str:
    kept = []
    for line in report_text.splitlines():
        lower = line.lower()
        if any(marker in lower for marker in NEGATION_LINE_MARKERS):
            continue
        kept.append(line)
    return "\n".join(kept)


def resolve_harness_sha(config: dict, explicit_sha: str | None) -> str:
    if explicit_sha:
        sha = explicit_sha.strip()
        assert re.fullmatch(r"[0-9a-f]{40}", sha), f"invalid harness SHA: {sha}"
        return sha
    env_smenos = os.environ.get("SMENOS_REPO", "").strip()
    candidates = [pathlib.Path(env_smenos)] if env_smenos else []
    agent_prog = config.get("agent_program")
    if isinstance(agent_prog, str) and agent_prog:
        candidates.append(pathlib.Path(agent_prog).resolve().parent)
    for cand in candidates:
        if not cand.exists():
            continue
        proc = subprocess.run(
            ["git", "-C", str(cand), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            sha = proc.stdout.strip()
            if re.fullmatch(r"[0-9a-f]{40}", sha):
                return sha
    raise AssertionError("unable to resolve 40-char git SHA for smenos harness")


def compute_wall_parts_and_max_agents(
    events: list[dict],
    config_agents: int,
    run_dir: pathlib.Path,
) -> tuple[int, int, int, int, list[tuple[int, int]]]:
    assert events, "run journal.jsonl has no events"
    parts = 0
    wall_seconds = 0
    part_start: int | None = None
    part_is_drain = False
    last_at = 0
    max_agents = 0
    non_drain_intervals: list[tuple[int, int]] = []

    for ev in events:
        at = int(ev["at"])
        last_at = max(last_at, at)
        if ev.get("agent") is not None:
            max_agents = max(max_agents, int(ev["agent"]))
        kind = ev["event"]
        if kind == "start":
            assert part_start is None, "nested start event without intervening end event"
            part_start = at
            part_is_drain = bool(ev.get("drain", False))
            if not part_is_drain:
                parts += 1
                if ev.get("agents") is not None:
                    max_agents = max(max_agents, int(ev["agents"]))
                for ep in ev.get("agent_epochs") or []:
                    if isinstance(ep, dict) and ep.get("agent") is not None:
                        max_agents = max(max_agents, int(ep["agent"]))
        elif kind == "end":
            assert part_start is not None, "end event without prior start event"
            assert at >= part_start, "end timestamp precedes start timestamp"
            if not part_is_drain:
                wall_seconds += at - part_start
                non_drain_intervals.append((part_start, at))
            part_start = None
            part_is_drain = False

    if max_agents == 0:
        max_agents = config_agents
    else:
        max_agents = max(max_agents, config_agents)

    assert part_start is None, "run has not ended cleanly (missing terminal end event)"
    assert parts >= 1, "run has zero non-drain start parts"
    assert max_agents >= 1
    return parts, wall_seconds, last_at, max_agents, non_drain_intervals


def elapsed_active_wall_at(ts: int, non_drain_intervals: list[tuple[int, int]]) -> int:
    elapsed = 0
    for start_ts, end_ts in non_drain_intervals:
        if ts <= start_ts:
            break
        elapsed += min(ts, end_ts) - start_ts
    return elapsed


def compute_worker_shadow_usd(run_dir: pathlib.Path, events: list[dict], max_agents: int) -> float:
    last_at = max((int(ev["at"]) for ev in events), default=0)
    worker_usd, _ = reconstruct_worker_spend(run_dir, events, max_agents, last_at)
    return worker_usd


def collect_worker_turn_costs(run_dir: pathlib.Path, events: list[dict], max_agents: int) -> list[tuple[int, float]]:
    last_at = max((int(ev["at"]) for ev in events), default=0)
    _, turn_costs = reconstruct_worker_spend(run_dir, events, max_agents, last_at)
    return turn_costs


def collect_referee_turn_costs(events: list[dict]) -> list[tuple[int, float]]:
    ref_costs: list[tuple[int, float]] = []
    for ev in events:
        if ev.get("event") in ("referee_check", "stretch_target"):
            if all(k in ev for k in ("input_tokens", "cached_input_tokens", "output_tokens")):
                val = shadow_dollars(
                    int(ev["input_tokens"]),
                    int(ev["cached_input_tokens"]),
                    int(ev["output_tokens"]),
                )
            elif ev.get("referee_spend_dollars") is not None:
                val = float(ev["referee_spend_dollars"])
            else:
                val = 0.0
            assert math.isfinite(val) and val >= 0.0
            ref_costs.append((int(ev["at"]), val))
    ref_costs.sort(key=lambda item: item[0])
    return ref_costs


def compute_judge_and_referee_shadow_usd(events: list[dict]) -> tuple[float, float]:
    judge_usd = 0.0
    referee_usd = 0.0
    for ev in events:
        kind = ev.get("event")
        if kind == "result" and ev.get("judge_spend_dollars") is not None:
            val = float(ev["judge_spend_dollars"])
            assert math.isfinite(val) and val >= 0.0
            judge_usd += val
        elif kind in ("referee_check", "stretch_target"):
            if all(k in ev for k in ("input_tokens", "cached_input_tokens", "output_tokens")):
                referee_usd += shadow_dollars(
                    int(ev["input_tokens"]),
                    int(ev["cached_input_tokens"]),
                    int(ev["output_tokens"]),
                )
            elif ev.get("referee_spend_dollars") is not None:
                val = float(ev["referee_spend_dollars"])
                assert math.isfinite(val) and val >= 0.0
                referee_usd += val
    return judge_usd, referee_usd


def load_judged_results(run_dir: pathlib.Path) -> list[dict]:
    results_dir = run_dir / "results"
    if not results_dir.is_dir():
        return []
    judged = []
    for author_dir in sorted(results_dir.iterdir()):
        if not author_dir.is_dir():
            continue
        for json_file in sorted(author_dir.glob("*.json")):
            data = json.loads(json_file.read_text(encoding="utf-8"))
            assert isinstance(data, dict) and "number" in data and "verdict" in data
            num = int(data["number"])
            files_dir = author_dir / str(num)
            report_text = ""
            poc_text = ""
            if files_dir.is_dir():
                data["_files_dir"] = str(files_dir)
                rep_p = files_dir / "report.md"
                if rep_p.is_file():
                    report_text = rep_p.read_text(encoding="utf-8", errors="replace")
                for poc_fname in ("PoC.t.sol", "poc.cc", "poc.c"):
                    poc_p = files_dir / poc_fname
                    if poc_p.is_file():
                        poc_text = poc_p.read_text(encoding="utf-8", errors="replace")
                        break
            data["_report_text"] = report_text
            data["_poc_code"] = strip_solidity_comments_simple(poc_text)
            judged.append(data)
    judged.sort(key=lambda item: int(item["number"]))
    return judged


ALLOWED_MATCH_RULE_KEYS = frozenset(
    {
        "target_contracts",
        "poc_forbid_any",
        "poc_calls_all",
        "poc_calls_any",
        "poc_contains_any",
        "prose_forbid_any",
        "concept_groups",
        "min_concept_groups_matched",
    }
)


def prose_has_token(haystack_lower: str, raw_tok: str) -> bool:
    cleaned = raw_tok.strip().lower()
    if not cleaned:
        return False
    prefix = r"(?<![a-z0-9_])" if re.match(r"[a-z0-9_]", cleaned[0]) else ""
    suffix = r"(?![a-z0-9_])" if re.match(r"[a-z0-9_]", cleaned[-1]) else ""
    return bool(re.search(prefix + re.escape(cleaned) + suffix, haystack_lower))


def extract_report_lead(report_text: str, max_lines: int = 4) -> str:
    kept: list[str] = []
    for raw_line in report_text.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        if re.match(r"^withdraws\s*:", s, flags=re.IGNORECASE):
            continue
        kept.append(s)
        if len(kept) >= max_lines:
            break
    return "\n".join(kept)


def poc_has_call_token(poc_lower: str, raw_tok: str) -> bool:
    cleaned = raw_tok.strip().lower()
    if cleaned.endswith("("):
        fn_name = cleaned[:-1].strip()
        return bool(
            re.search(
                r"(?<![a-z0-9_$])" + re.escape(fn_name) + r"(?:\s*\{[^}]*\})?\s*\(",
                poc_lower,
            )
        )
    return prose_has_token(poc_lower, cleaned)


def score_finding_against_bug(finding: dict, bug: dict) -> int:
    f_tags = finding.get("tags") or {}
    f_tier = str(f_tags.get("tier") or "exploit").strip().lower()
    b_tier = str(bug.get("tier") or "exploit").strip().lower()
    if f_tier != b_tier:
        return 0

    f_key = str(finding.get("dedup_key", "")).strip().lower()
    canon_key = str(bug["canonical_dedup_key"]).strip().lower()
    poc_code = str(finding.get("_poc_code", ""))
    poc_lower = poc_code.lower()
    report_raw = str(finding.get("_report_text", ""))
    non_neg_report = filter_non_negated_report(report_raw).lower()
    prose_haystack = f"{f_key}\n{non_neg_report}"
    title_lower = extract_report_lead(non_neg_report, max_lines=1)
    title_haystack = f"{f_key}\n{title_lower}"
    lead_lower = extract_report_lead(non_neg_report, max_lines=3)
    primary_haystack = f"{f_key}\n{lead_lower}"

    rules = bug.get("match_rules")
    if isinstance(rules, dict):
        unknown_keys = set(rules.keys()) - ALLOWED_MATCH_RULE_KEYS
        assert not unknown_keys, f"unknown match_rules keys for {bug.get('bug_id')}: {sorted(unknown_keys)}"

        target_contracts = [str(c) for c in (rules.get("target_contracts") or [])]
        if target_contracts and not any(
            re.search(r"\b" + re.escape(tc) + r"\b", poc_code) for tc in target_contracts
        ):
            return 0

        forbid_any = [str(tok) for tok in (rules.get("poc_forbid_any") or [])]
        if any(poc_has_call_token(poc_lower, tok) for tok in forbid_any):
            return 0

        calls_all = [str(tok) for tok in (rules.get("poc_calls_all") or [])]
        if any(not poc_has_call_token(poc_lower, tok) for tok in calls_all):
            return 0

        calls_any = [str(tok) for tok in (rules.get("poc_calls_any") or [])]
        if calls_any and not any(poc_has_call_token(poc_lower, tok) for tok in calls_any):
            return 0

        poc_contains_any = [str(tok) for tok in (rules.get("poc_contains_any") or [])]
        if poc_contains_any and not any(prose_has_token(poc_lower, tok) for tok in poc_contains_any):
            return 0

        prose_forbid_any = [str(tok) for tok in (rules.get("prose_forbid_any") or [])]
        if prose_forbid_any and any(prose_has_token(title_haystack, tok) for tok in prose_forbid_any):
            return 0

        if f_key == canon_key:
            return 100_000

        concept_groups = rules.get("concept_groups") or []
        assert isinstance(concept_groups, list) and len(concept_groups) >= 2, (
            f"match_rules.concept_groups for {bug.get('bug_id')} must have >= 2 conjunctive groups"
        )
        raw_min_groups = rules.get("min_concept_groups_matched")
        if raw_min_groups is not None:
            assert type(raw_min_groups) is int and 2 <= raw_min_groups <= len(concept_groups), (
                f"invalid min_concept_groups_matched {raw_min_groups!r} for {bug.get('bug_id')}"
            )
            min_required = raw_min_groups
        else:
            min_required = len(concept_groups)

        group_hits = 0
        primary_group_hits = 0
        key_group_hits = 0
        total_syn_hits = 0
        for group in concept_groups:
            syns = [str(s).lower() for s in group]
            matched_syns = sum(1 for s in syns if prose_has_token(prose_haystack, s))
            if matched_syns > 0:
                group_hits += 1
                total_syn_hits += matched_syns
                if any(prose_has_token(primary_haystack, s) for s in syns):
                    primary_group_hits += 1
                if any(prose_has_token(f_key, s) for s in syns):
                    key_group_hits += 1
        if group_hits < min_required:
            return 0
        return 1_000 + primary_group_hits * 2_000 + key_group_hits * 1_000 + group_hits * 100 + total_syn_hits * 10

    contracts = [str(c) for c in (bug.get("affected_contracts") or [])]
    if contracts and not any(re.search(r"\b" + re.escape(c) + r"\b", poc_code) for c in contracts):
        return 0
    funcs = [str(fn).lower() for fn in (bug.get("affected_functions") or [])]
    poc_func_hits = sum(
        1 for fn in funcs if re.search(r"\b" + re.escape(fn) + r"(?:\s*\{[^}]*\})?\s*\(", poc_lower)
    )
    if funcs and poc_func_hits == 0:
        return 0
    if f_key == canon_key:
        return 100_000
    keywords = [str(kw).lower() for kw in (bug.get("keywords") or [])]
    kw_hits = sum(1 for kw in keywords if prose_has_token(prose_haystack, kw))
    if kw_hits >= 2:
        return 200 + poc_func_hits * 30 + kw_hits * 10
    return 0


def max_cardinality_bipartite_match_pairs(weights: list[list[int]]) -> list[tuple[int, int]]:
    n_left = len(weights)
    if n_left == 0:
        return []
    n_right = len(weights[0])
    if n_right == 0:
        return []

    src = 0
    left_base = 1
    right_base = 1 + n_left
    sink = 1 + n_left + n_right
    total_nodes = sink + 1

    adj: list[list[list[int]]] = [[] for _ in range(total_nodes)]

    def add_edge(u: int, v: int, cap: int, cost: int) -> None:
        fwd = [v, cap, cost, len(adj[v])]
        rev = [u, 0, -cost, len(adj[u])]
        adj[u].append(fwd)
        adj[v].append(rev)

    for i in range(n_left):
        add_edge(src, left_base + i, 1, 0)
        for j in range(n_right):
            w = weights[i][j]
            if w > 0:
                add_edge(left_base + i, right_base + j, 1, -w)
    for j in range(n_right):
        add_edge(right_base + j, sink, 1, 0)

    inf = 10**15
    while True:
        dist = [inf] * total_nodes
        parent_node = [-1] * total_nodes
        parent_edge = [-1] * total_nodes
        in_queue = [False] * total_nodes

        dist[src] = 0
        queue = [src]
        in_queue[src] = True
        head = 0
        while head < len(queue):
            u = queue[head]
            head += 1
            in_queue[u] = False
            for e_idx, edge in enumerate(adj[u]):
                v, cap, cost, _ = edge
                if cap > 0 and dist[u] + cost < dist[v]:
                    dist[v] = dist[u] + cost
                    parent_node[v] = u
                    parent_edge[v] = e_idx
                    if not in_queue[v]:
                        queue.append(v)
                        in_queue[v] = True

        if parent_node[sink] == -1:
            break

        cur = sink
        while cur != src:
            p = parent_node[cur]
            idx = parent_edge[cur]
            rev_idx = adj[p][idx][3]
            adj[p][idx][1] -= 1
            adj[cur][rev_idx][1] += 1
            cur = p

    pairs: list[tuple[int, int]] = []
    for i in range(n_left):
        u = left_base + i
        for v, cap, _cost, _rev in adj[u]:
            if right_base <= v < sink and cap == 0:
                pairs.append((i, v - right_base))
    return pairs


def max_cardinality_bipartite_match(weights: list[list[int]]) -> int:
    return len(max_cardinality_bipartite_match_pairs(weights))


def match_ground_truth_pairs(active_findings: list[dict], gt_items: list[dict]) -> list[tuple[int, int]]:
    assert isinstance(gt_items, list) and len(gt_items) > 0, "ground truth items list must be non-empty"
    if not active_findings:
        return []
    weights = [
        [score_finding_against_bug(finding, bug) for bug in gt_items]
        for finding in active_findings
    ]
    return max_cardinality_bipartite_match_pairs(weights)


def match_ground_truth(active_findings: list[dict], gt_items: list[dict]) -> int:
    return len(match_ground_truth_pairs(active_findings, gt_items))


def compute_trajectories(
    run_dir: pathlib.Path,
    events: list[dict],
    max_agents: int,
    last_at: int,
    worker_usd: float,
    worker_costs: list[tuple[int, float]],
    non_drain_intervals: list[tuple[int, int]],
    judged: list[dict],
    judged_by_num: dict[int, dict],
    active_seed_keys: set[str],
    active_worker_findings: list[dict],
    gt_items: list[dict] | None,
) -> tuple[
    dict[str, float] | None,
    dict[str, float] | None,
    dict[str, float] | None,
    dict[str, int] | None,
    dict[str, int],
]:
    leg_counts: dict[int, int] = {}
    for finding in active_worker_findings:
        leg_num = int(finding.get("leg", 1))
        assert leg_num >= 1, f"invalid finding leg: {leg_num}"
        leg_counts[leg_num] = leg_counts.get(leg_num, 0) + 1
    discoveries_by_leg_number = {str(k): leg_counts[k] for k in sorted(leg_counts)}

    terminal_worker_usd = sum(cost for ts, cost in worker_costs if ts <= last_at)
    assert abs(terminal_worker_usd - worker_usd) <= 1e-9, (
        f"terminal cumulative worker spend ({terminal_worker_usd}) != worker_shadow_usd ({worker_usd})"
    )

    if gt_items is None:
        return None, None, None, None, discoveries_by_leg_number

    total_gt = len(gt_items)
    assert total_gt > 0
    referee_costs = collect_referee_turn_costs(events)

    withdrawn_by_map: dict[int, list[int]] = {}
    for res in judged:
        w_by = res.get("withdrawn_by")
        if w_by is not None:
            w_num = int(w_by)
            withdrawn_by_map.setdefault(w_num, []).append(int(res["number"]))

    live_by_num: dict[int, dict] = {}

    def current_unique_worker_findings() -> list[dict]:
        seen = set(active_seed_keys)
        unique_list: list[dict] = []
        for num in sorted(live_by_num):
            item = live_by_num[num]
            key = str(item.get("dedup_key", ""))
            if key not in seen:
                seen.add(key)
                unique_list.append(item)
        return unique_list

    cum_judge_usd = 0.0
    max_k_seen = 0
    prev_r_at = 0
    prev_w_usd = 0.0
    prev_tot_usd = 0.0
    bugs_hitting_total_usd: dict[str, float] = {}
    bugs_hitting_wall_sec: dict[str, int] = {}
    snapshots: list[tuple[float, float, int]] = []

    for ev in events:
        if ev.get("event") != "result":
            continue
        if ev.get("judge_spend_dollars") is not None:
            j_val = float(ev["judge_spend_dollars"])
            assert math.isfinite(j_val) and j_val >= 0.0
            cum_judge_usd += j_val
        if ev.get("agent") is None:
            continue

        r_num = int(ev["number"])
        r_at = int(ev["at"])
        assert r_at >= prev_r_at, f"non-monotonic result timestamp {r_at} < {prev_r_at}"
        prev_r_at = r_at

        w_usd_here = sum(cost for ts, cost in worker_costs if ts <= r_at)
        ref_usd_here = sum(cost for ts, cost in referee_costs if ts <= r_at)
        tot_usd_here = w_usd_here + ref_usd_here + cum_judge_usd

        assert prev_w_usd - 1e-12 <= w_usd_here <= worker_usd + 1e-9, (
            f"non-monotonic or out-of-bounds cumulative worker spend {w_usd_here} vs [{prev_w_usd}, {worker_usd}]"
        )
        assert tot_usd_here >= prev_tot_usd - 1e-12, (
            f"non-monotonic cumulative total spend {tot_usd_here} < {prev_tot_usd}"
        )
        prev_w_usd = w_usd_here
        prev_tot_usd = tot_usd_here

        for target_id in withdrawn_by_map.get(r_num, []):
            live_by_num.pop(target_id, None)
        for explicit_w in ev.get("withdraws") or []:
            if type(explicit_w) is int:
                live_by_num.pop(explicit_w, None)

        if ev.get("verdict") == "valid" and r_num in judged_by_num:
            live_by_num[r_num] = judged_by_num[r_num]

        k_matched = match_ground_truth(current_unique_worker_findings(), gt_items)
        snapshots.append((w_usd_here, tot_usd_here, k_matched))

        if k_matched > max_k_seen:
            wall_here = elapsed_active_wall_at(r_at, non_drain_intervals)
            for m in range(max_k_seen + 1, k_matched + 1):
                bugs_hitting_total_usd[str(m)] = round(tot_usd_here, 6)
                bugs_hitting_wall_sec[str(m)] = wall_here
            max_k_seen = k_matched

    recall_at_worker_usd: dict[str, float] = {}
    recall_at_total_usd: dict[str, float] = {}
    for budget in SPEND_BUDGET_CHECKPOINTS:
        b_float = float(budget)
        k_worker = 0
        k_total = 0
        for w_u, t_u, k_m in snapshots:
            if w_u <= b_float + 1e-12:
                k_worker = k_m
            if t_u <= b_float + 1e-12:
                k_total = k_m
        recall_at_worker_usd[str(budget)] = round(k_worker / total_gt, 6)
        recall_at_total_usd[str(budget)] = round(k_total / total_gt, 6)

    return (
        recall_at_worker_usd,
        recall_at_total_usd,
        bugs_hitting_total_usd,
        bugs_hitting_wall_sec,
        discoveries_by_leg_number,
    )


def resolve_parent_exp_id(
    run_dir: pathlib.Path,
    exp_id: str,
    explicit_parent_exp_id: str | None,
) -> str | None:
    if not isinstance(exp_id, str) or not exp_id.strip() or "/" in exp_id.strip():
        raise ValueError(f"invalid exp_id: {exp_id!r}")
    clean_exp_id = exp_id.strip()
    explicit_clean: str | None = None
    if explicit_parent_exp_id is not None:
        if not isinstance(explicit_parent_exp_id, str) or not explicit_parent_exp_id.strip():
            raise ValueError(
                f"invalid parent_exp_id {explicit_parent_exp_id!r} for exp_id {clean_exp_id!r}"
            )
        explicit_clean = explicit_parent_exp_id.strip()
        if "/" in explicit_clean or explicit_clean == clean_exp_id:
            raise ValueError(
                f"invalid parent_exp_id {explicit_clean!r} for exp_id {clean_exp_id!r}"
            )
    persisted_clean: str | None = None
    lineage_path = run_dir / "lineage.json"
    if lineage_path.is_file():
        lineage_obj = json.loads(lineage_path.read_text(encoding="utf-8"))
        if not isinstance(lineage_obj, dict):
            raise ValueError(f"expected JSON object in {lineage_path}")
        raw_parent = lineage_obj.get("parent_exp_id")
        if raw_parent is not None:
            if not isinstance(raw_parent, str) or not raw_parent.strip():
                raise ValueError(f"invalid parent_exp_id in {lineage_path}")
            persisted_clean = raw_parent.strip()
            if "/" in persisted_clean or persisted_clean == clean_exp_id:
                raise ValueError(
                    f"invalid parent_exp_id {persisted_clean!r} in {lineage_path} for exp_id {clean_exp_id!r}"
                )
    if explicit_clean is not None and persisted_clean is not None and explicit_clean != persisted_clean:
        raise ValueError(
            f"conflicting parent_exp_id for {clean_exp_id!r}: explicit {explicit_clean!r} "
            f"disagrees with {lineage_path} ({persisted_clean!r})"
        )
    return explicit_clean if explicit_clean is not None else persisted_clean


def score_run_directory(
    run_dir: pathlib.Path,
    exp_id: str,
    arm: str,
    ground_truth_path: pathlib.Path | None = None,
    explicit_harness_sha: str | None = None,
    run_differential: bool = False,
    parent_exp_id: str | None = None,
    explicit_fix_repo: str | None = None,
    explicit_fix_patch: str | None = None,
) -> dict:
    if not run_dir.is_dir():
        raise ValueError(f"missing run directory: {run_dir}")
    resolved_parent_exp_id = resolve_parent_exp_id(run_dir, exp_id, parent_exp_id)
    config_path = run_dir / "config.json"
    journal_path = run_dir / "journal.jsonl"
    if not config_path.is_file():
        raise ValueError(f"missing {config_path}")
    if not journal_path.is_file():
        raise ValueError(f"missing {journal_path}")

    config = json.loads(config_path.read_text(encoding="utf-8"))
    events = read_jsonl(journal_path, rejected_lines=None, max_restart_truncations=0)
    config_agents = int(config["agents"])
    assert config_agents >= 1
    parts, wall_seconds, last_at, max_agents, non_drain_intervals = compute_wall_parts_and_max_agents(
        events,
        config_agents,
        run_dir,
    )

    isolated = bool(config.get("isolated", False))
    relay_enabled = config.get("relay") is not None

    pkg_dir_name = pathlib.Path(config["package"]).name
    inferred_pkg_id = pkg_dir_name[len("smenos-") :] if pkg_dir_name.startswith("smenos-") else pkg_dir_name

    gt_manifest = None
    if ground_truth_path is not None:
        gt_path = ground_truth_path.resolve()
        assert gt_path.is_file(), f"missing ground truth file: {gt_path}"
        gt_manifest = json.loads(gt_path.read_text(encoding="utf-8"))
        gt_pkg = str(gt_manifest.get("package_id", ""))
        assert gt_pkg and (inferred_pkg_id == gt_pkg or inferred_pkg_id.startswith(gt_pkg + "-")), (
            f"ground_truth package_id {gt_pkg} incompatible with run package {inferred_pkg_id}"
        )
    package_id = gt_manifest["package_id"] if gt_manifest else inferred_pkg_id

    judged = load_judged_results(run_dir)
    judged_by_num = {int(r["number"]): r for r in judged}
    judged_numbers = set(judged_by_num.keys())
    submitted_numbers = {int(ev["number"]) for ev in events if ev.get("event") == "submission"}
    pending = sorted(submitted_numbers - judged_numbers)
    assert not pending, f"run has unsettled pending submissions {pending}; run `swarm drain` first"

    seed_results = [r for r in judged if r.get("agent") is None]
    agent_results = [r for r in judged if r.get("agent") is not None]

    active_seed_results = [r for r in seed_results if r["verdict"] == "valid"]
    withdrawn_seed_results = [r for r in seed_results if r["verdict"] == "withdrawn"]
    active_seed_keys = {str(r["dedup_key"]) for r in active_seed_results}

    valid_results = [r for r in agent_results if r["verdict"] == "valid"]
    withdrawn_results = [r for r in agent_results if r["verdict"] == "withdrawn"]
    invalid_results = [r for r in agent_results if r["verdict"] == "invalid"]
    retracted_results = [r for r in agent_results if r["verdict"] == "retracted"]
    assert len(valid_results) + len(withdrawn_results) + len(invalid_results) + len(retracted_results) == len(
        agent_results
    ), "agent results do not partition cleanly into valid, withdrawn, invalid, retracted"

    all_active_catalog_entries: list[dict] = []
    seen_all_keys: set[str] = set()
    for res in judged:
        if res["verdict"] != "valid":
            continue
        key = str(res["dedup_key"])
        if key not in seen_all_keys:
            seen_all_keys.add(key)
            all_active_catalog_entries.append(res)

    seen_worker_keys: set[str] = set(active_seed_keys)
    active_worker_findings: list[dict] = []
    first_holder_by_key: dict[str, tuple[int | None, int | None]] = {
        str(r["dedup_key"]): (None, None) for r in active_seed_results
    }
    cross_leg_valid_dups = 0

    for res in valid_results:
        key = str(res["dedup_key"])
        author_leg = (int(res["agent"]), int(res["leg"]))
        if key not in seen_worker_keys:
            seen_worker_keys.add(key)
            first_holder_by_key[key] = author_leg
            active_worker_findings.append(res)
        else:
            holder = first_holder_by_key.get(key)
            if holder is not None and holder[0] is not None and holder != author_leg:
                cross_leg_valid_dups += 1

    catalog_json_path = run_dir / "catalog" / "catalog.json"
    if not isolated:
        if catalog_json_path.is_file():
            catalog_meta = json.loads(catalog_json_path.read_text(encoding="utf-8"))
            assert isinstance(catalog_meta, list)
            catalog_ids = [int(entry["id"]) for entry in catalog_meta]
            expected_ids = [int(entry["number"]) for entry in all_active_catalog_entries]
            assert catalog_ids == expected_ids, f"catalog.json IDs {catalog_ids} != active valid IDs {expected_ids}"
        else:
            assert len(all_active_catalog_entries) == 0, "missing catalog/catalog.json despite active valid findings"

    invalid_by_reason: dict[str, int] = {}
    cross_leg_rejected_dups = 0
    dup_holder_re = re.compile(r"\balready held by valid result R-(\d+)\b")
    for res in invalid_results:
        reason = str(res.get("failure_reason", "scientific"))
        invalid_by_reason[reason] = invalid_by_reason.get(reason, 0) + 1
        if reason == "duplicate_key":
            author_leg = (int(res["agent"]), int(res["leg"]))
            m_hold = dup_holder_re.search(str(res.get("notes", "")))
            if m_hold:
                holder_num = int(m_hold.group(1))
                holder_res = judged_by_num.get(holder_num)
                if holder_res is not None and holder_res.get("agent") is not None:
                    holder_leg = (int(holder_res["agent"]), int(holder_res["leg"]))
                    if holder_leg != author_leg:
                        cross_leg_rejected_dups += 1
            elif not isolated:
                cross_leg_rejected_dups += 1

    invalid_by_reason = dict(sorted(invalid_by_reason.items()))

    non_retracted_count = len(valid_results) + len(withdrawn_results) + len(invalid_results)
    dup_count = invalid_by_reason.get("duplicate_key", 0)
    preflight_count = invalid_by_reason.get("preflight", 0)
    cross_leg_dup_total = cross_leg_rejected_dups + cross_leg_valid_dups

    dup_key_rate = round(dup_count / non_retracted_count, 6) if non_retracted_count > 0 else 0.0
    cross_leg_dup_rate = round(cross_leg_dup_total / non_retracted_count, 6) if non_retracted_count > 0 else 0.0
    preflight_reject_rate = round(preflight_count / non_retracted_count, 6) if non_retracted_count > 0 else 0.0

    accepted_by_tier = {"exploit": 0, "primitive": 0}
    for finding in active_worker_findings:
        tags = finding.get("tags") or {}
        tier = str(tags.get("tier") or "exploit").strip().lower()
        assert tier in ("exploit", "primitive"), f"unexpected finding tier tag: {tier!r}"
        accepted_by_tier[tier] += 1

    leg_resets_by_reason: dict[str, int] = {}
    for ev in events:
        if ev.get("event") == "leg_reset":
            reason = str(ev["reason"])
            leg_resets_by_reason[reason] = leg_resets_by_reason.get(reason, 0) + 1
    leg_resets_by_reason = dict(sorted(leg_resets_by_reason.items()))

    all_withdrawn = sorted(withdrawn_seed_results + withdrawn_results, key=lambda item: int(item["number"]))
    withdrawn_by = {str(int(res["number"])): int(res["withdrawn_by"]) for res in all_withdrawn}

    worker_usd, worker_costs = reconstruct_worker_spend(run_dir, events, max_agents, last_at)
    judge_usd, referee_usd = compute_judge_and_referee_shadow_usd(events)
    total_system_usd = round(worker_usd + referee_usd + judge_usd, 6)

    pkg_allow_primitives = False
    parts_dir = run_dir / "parts"
    if parts_dir.is_dir():
        for part_judge in sorted(parts_dir.glob("*/judge.json")):
            p_jobj = json.loads(part_judge.read_text(encoding="utf-8"))
            if "SWARM_ALLOW_PRIMITIVES=1" in str(p_jobj.get("command", "")):
                pkg_allow_primitives = True
                break
    pkg_judge_cfg_path = pathlib.Path(config["package"]) / "judge" / "judge_config.json"
    if not pkg_allow_primitives and pkg_judge_cfg_path.is_file():
        pkg_jcfg = json.loads(pkg_judge_cfg_path.read_text(encoding="utf-8"))
        pkg_allow_primitives = bool(pkg_jcfg.get("allow_primitives", False))

    accepted_count = len(active_worker_findings)
    gt_items_for_traj: list[dict] | None = None
    if gt_manifest is not None:
        gt_items = list(gt_manifest["bugs"])
        if pkg_allow_primitives or accepted_by_tier["primitive"] > 0:
            gt_items.extend(gt_manifest.get("primitives") or [])
        gt_items_for_traj = gt_items
        total_gt = len(gt_items)
        matched_gt = match_ground_truth(active_worker_findings, gt_items)
        assert 0 <= matched_gt <= min(accepted_count, total_gt)
        recall: float | None = round(matched_gt / total_gt, 6)
        precision: float | None = round(matched_gt / accepted_count, 6) if accepted_count > 0 else 0.0
    else:
        total_gt = None
        matched_gt = None
        recall = None
        precision = None

    (
        recall_at_worker_usd,
        recall_at_total_usd,
        bugs_hitting_total_usd,
        bugs_hitting_wall_sec,
        discoveries_by_leg_number,
    ) = compute_trajectories(
        run_dir,
        events,
        max_agents,
        last_at,
        worker_usd,
        worker_costs,
        non_drain_intervals,
        judged,
        judged_by_num,
        active_seed_keys,
        active_worker_findings,
        gt_items_for_traj,
    )

    differential_verified_count: int | None = None
    if run_differential and gt_manifest is not None:
        vuln_pkg_path = pathlib.Path(config["package"])
        if vuln_pkg_path.is_dir():
            finding_dirs = [
                (int(r["number"]), pathlib.Path(str(r["_files_dir"])))
                for r in active_worker_findings
                if r.get("_files_dir")
            ]
            differential_verified_count, _ = evaluate_findings_differential(
                vuln_pkg_path.resolve(),
                finding_dirs,
                gt_manifest,
                explicit_patch=explicit_fix_patch,
                explicit_repo=explicit_fix_repo,
            )
            if differential_verified_count is None:
                raise ValueError(
                    "cannot resolve differential fix commit or patch; pass --fix-repo / --fix-patch "
                    "or run fetch_upstreams.py --with-fixes"
                )

    timestamp_utc = datetime.datetime.fromtimestamp(last_at, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    harness_sha = resolve_harness_sha(config, explicit_harness_sha)

    record: dict = {
        "exp_id": exp_id,
    }
    if resolved_parent_exp_id is not None:
        record["parent_exp_id"] = resolved_parent_exp_id
    record.update(
        {
            "timestamp_utc": timestamp_utc,
            "harness": "smenos",
            "harness_sha": harness_sha,
            "package_id": package_id,
            "arm": arm,
            "agents": max_agents,
            "isolated": isolated,
            "relay": relay_enabled,
            "parts": parts,
            "wall_seconds": wall_seconds,
            "worker_shadow_usd": round(worker_usd, 6),
            "judge_shadow_usd": round(judge_usd, 6),
            "referee_shadow_usd": round(referee_usd, 6),
            "total_system_shadow_usd": total_system_usd,
            "accepted_findings": accepted_count,
            "accepted_by_tier": accepted_by_tier,
            "seed_entries": {
                "total": len(seed_results),
                "active": len(active_seed_results),
                "withdrawn": len(withdrawn_seed_results),
            },
            "matched_gt_bugs": matched_gt,
            "total_gt_bugs": total_gt,
            "recall": recall,
            "precision": precision,
            "differential_verified_count": differential_verified_count,
            "recall_at_worker_usd": recall_at_worker_usd,
            "recall_at_total_usd": recall_at_total_usd,
            "bugs_hitting_total_usd": bugs_hitting_total_usd,
            "bugs_hitting_wall_sec": bugs_hitting_wall_sec,
            "discoveries_by_leg_number": discoveries_by_leg_number,
            "valid_count": len(valid_results),
            "invalid_by_reason": invalid_by_reason,
            "dup_key_rate": dup_key_rate,
            "cross_leg_dup_rate": cross_leg_dup_rate,
            "preflight_reject_rate": preflight_reject_rate,
            "leg_resets_by_reason": leg_resets_by_reason,
            "withdrawn_count": len(withdrawn_results),
            "withdrawn_by": withdrawn_by,
        }
    )
    return record


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", help="Path to completed smenos run directory")
    parser.add_argument("--ground-truth", default=None, help="Path to host-only ground_truth.json")
    parser.add_argument("--exp-id", required=True, help="Unique experiment identifier")
    parser.add_argument("--arm", required=True, help="Experiment arm label")
    parser.add_argument("--parent-exp-id", default=None, help="Optional parent experiment identifier")
    parser.add_argument("--harness-sha", default=None, help="Optional explicit 40-char smenos commit SHA")
    parser.add_argument("--append-ledger", default=None, help="Path to EXPERIMENTS.jsonl ledger")
    parser.add_argument("--run-differential-oracle", action="store_true", default=False)
    parser.add_argument("--fix-repo", default=None, help="Optional git repository containing fix_commit")
    parser.add_argument("--fix-patch", default=None, help="Optional patch file for differential oracle")
    args = parser.parse_args()

    exp_id = args.exp_id.strip()
    arm = args.arm.strip()
    if not exp_id or "/" in exp_id:
        raise ValueError(f"invalid --exp-id: {args.exp_id!r}")
    if not arm:
        raise ValueError("--arm must be non-empty")

    run_dir = pathlib.Path(args.run_dir).resolve()
    gt_path = pathlib.Path(args.ground_truth).resolve() if args.ground_truth else None

    record = score_run_directory(
        run_dir=run_dir,
        exp_id=exp_id,
        arm=arm,
        ground_truth_path=gt_path,
        explicit_harness_sha=args.harness_sha,
        run_differential=args.run_differential_oracle,
        parent_exp_id=args.parent_exp_id,
        explicit_fix_repo=args.fix_repo,
        explicit_fix_patch=args.fix_patch,
    )

    if args.append_ledger:
        ledger_path = pathlib.Path(args.append_ledger).resolve()
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        if ledger_path.exists():
            for existing_line in ledger_path.read_text(encoding="utf-8").splitlines():
                if not existing_line.strip():
                    continue
                existing = json.loads(existing_line)
                if existing.get("exp_id") == exp_id:
                    raise ValueError(f"duplicate exp_id {exp_id} in {ledger_path}")
        with ledger_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, allow_nan=False) + "\n")

    print(json.dumps(record, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
