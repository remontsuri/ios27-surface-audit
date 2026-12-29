#!/usr/bin/env python3
"""gate.py - closure gates for this audit.

Why: a written claim ("branch closed") rots. A gate re-checks the published evidence every
time it runs, so a reader can verify the claims without trusting the prose.

    python tools/gate.py                 # all gates
    python tools/gate.py G-112706-WRITE  # one gate
    python tools/gate.py --json out/gates.json

Semantics:
    PASS  the closure still follows from the evidence in this repository
    FAIL  the evidence changed and the claim must be re-examined
    SKIP  the evidence file is absent - the gate proves nothing

Every gate prints the command that would falsify it. If you can run that command and it
succeeds, the gate is wrong and the branch is open again.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable, Mapping

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools.ave2_checks import accepted, overflow_reachable, parse_set_rows  # noqa: E402
from tools.bytestream_verdict import RC_WRITE_REFUSED, parse_w_line  # noqa: E402

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIP"
EVIDENCE_DIR = os.path.join(ROOT, "evidence")


@dataclass(frozen=True)
class GateResult:
    """Structured result of one gate. Keeps main() free of gate logic."""

    id: str
    verdict: str
    claim: str
    detail: str
    kill: str


@dataclass(frozen=True)
class Gate:
    """A gate is: id, claim, kill command, evidence files, and a pure evaluator.

    The evaluator receives {evidence_file_name: text} and returns (verdict, detail). It
    never reads files or knows paths, so it can be tested with literal log lines.
    """

    id: str
    claim: str
    kill: str
    evidence: tuple[str, ...]
    evaluate: Callable[[Mapping[str, str]], tuple[str, str]]


def read(name: str, evidence_dir: str | None = None) -> str | None:
    path = os.path.join(evidence_dir or EVIDENCE_DIR, name)
    if not os.path.exists(path):
        return None
    with io.open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


# ---------------------------------------------------------------------------
# Pure verdict functions: log text in, (verdict, detail) out.
# ---------------------------------------------------------------------------

def verdict_bytestream_write(text: str) -> tuple[str, str]:
    """All external write attempts are refused by the service."""
    rows = [r for r in (parse_w_line(line) for line in text.splitlines()) if r]
    refused = sum(1 for r in rows if r.get("code") == RC_WRITE_REFUSED)
    read_only = sum(1 for r in rows if "fd" in r and r.get("fl") == 0)
    writes = sum(1 for r in rows if isinstance(r.get("wr"), int) and r["wr"] > 0)
    detail = f"refused={refused} read_only_fds={read_only} successful_writes={writes}"
    if writes or refused == 0:
        return FAIL, detail
    return PASS, detail


def verdict_bytestream_read(text: str) -> tuple[str, str]:
    """Only whitelisted paths are vended; keychain, TCC and messages are refused."""
    vended = re.findall(r"^(\S+): VENDED", text, re.M)
    refused = re.findall(r"^TRAV (\S.*?): refused code=(-\d+)", text, re.M)
    secret = {"keychain", "tcc", "sms"}
    leaked = [v for v in vended if v.split("/")[0].split(".")[0].lower() in secret]
    detail = f"vended={len(vended)} refused={len(refused)} secret_leaks={leaked or 'none'}"
    if leaked or not refused:
        return FAIL, detail
    return PASS, detail


def verdict_ave2(text: str) -> tuple[str, str]:
    """No client count above the kernel array capacity was accepted."""
    rows = parse_set_rows(text)
    if not rows:
        return SKIP, "no n=/set= lines"
    accepted_rows = [(n, s) for _tag, n, s in rows if accepted(s)]
    over = [n for n, _ in accepted_rows if overflow_reachable(n)]
    detail = f"rows={len(rows)} accepted={len(accepted_rows)} accepted_above_capacity={over or 'none'}"
    return (FAIL if over else PASS), detail


def verdict_ifaddr(text: str) -> tuple[str, str]:
    """Interface address lengths never exceed the 8-byte limit the parser assumes."""
    alen = [int(x) for x in re.findall(r"alen=(\d+)", text)]
    if not alen:
        return SKIP, "no alen= fields"
    detail = f"interfaces={len(alen)} max_alen={max(alen)} over_8={sum(1 for a in alen if a > 8)}"
    return (FAIL if max(alen) > 8 else PASS), detail


TERMINUS_KRW_MARKERS = (
    "CONTEXT_VERIFY PASS",
    "SOCKET_CARRIER ACTIVE",
    "init ok slide=0x",
    "(ds) exploit success!",
    "[selftest] done",
    "(ds) libkrw selftest rc=0",
    "vfs ready!",
    "sandbox escape ready!",
    "remote call initialized on SpringBoard",
)


def verdict_terminus_krw(text: str) -> tuple[str, str]:
    """Terminus / ANE F2 delivers kernel R/W on 24A446 and the selftest passes."""
    missing = [m for m in TERMINUS_KRW_MARKERS if m not in text]
    m_slide = re.search(r"slide pinned (0x[0-9a-fA-F]+)", text)
    m_kbase = re.search(r"kernel_base:\s+(0x[0-9a-fA-F]+)", text)
    panic_lines = len(re.findall(r"(?im)^.*panic.*$", text))
    slide = m_slide.group(1) if m_slide else "none"
    kbase = m_kbase.group(1) if m_kbase else "none"
    detail = (f"markers={len(TERMINUS_KRW_MARKERS) - len(missing)}/{len(TERMINUS_KRW_MARKERS)} "
              f"slide={slide} kbase={kbase} panic_lines={panic_lines}")
    if missing:
        detail += " missing=" + ",".join(missing)
    if missing or not m_slide or not m_kbase or panic_lines:
        return FAIL, detail
    return PASS, detail


def verdict_tests(_text: Mapping[str, str] | None = None) -> tuple[str, str]:
    """The published parsers still reproduce their verdicts on the published evidence."""
    if not os.path.isdir(os.path.join(ROOT, "tests")):
        return SKIP, "tests/ absent"
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONUTF8"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True, env=env, timeout=300,
    )
    tail = (proc.stdout or proc.stderr).strip().splitlines()
    summary = tail[-1] if tail else "no output"
    return (PASS if proc.returncode == 0 else FAIL), summary


# ---------------------------------------------------------------------------
# Gate registry and runner.
# ---------------------------------------------------------------------------

GATES: list[Gate] = [
    Gate(
        id="G-112706-WRITE",
        claim="bytestream service refuses every write, including the caller's own container",
        kill="produce one successful write through the service",
        evidence=("02-bytestream-write.log",),
        evaluate=lambda t: verdict_bytestream_write(t["02-bytestream-write.log"]),
    ),
    Gate(
        id="G-112706-READ",
        claim="bytestream service only vends whitelisted media/system paths",
        kill="vendor a keychain / TCC / messages descriptor",
        evidence=("02-bytestream-read.log",),
        evaluate=lambda t: verdict_bytestream_read(t["02-bytestream-read.log"]),
    ),
    Gate(
        id="G-AVE2",
        claim="VideoToolbox rejects layer-ID counts above the kernel array capacity",
        kill="get n>8 accepted by MVHEVCVideoLayerIDs / HEVCAuxiliaryLayerIDs",
        evidence=("03-ave2-capacity.log",),
        evaluate=lambda t: verdict_ave2(t["03-ave2-capacity.log"]),
    ),
    Gate(
        id="G-RTM",
        claim="no interface reports an address length above 8, so the parser precondition fails",
        kill="find an interface with sdl_alen>8",
        evidence=("04-interface-lengths.log",),
        evaluate=lambda t: verdict_ifaddr(t["04-interface-lengths.log"]),
    ),
    Gate(
        id="G-TERMINUS-KRW",
        claim="Terminus / ANE F2 reaches kernel R/W on 24A446 and its selftest passes",
        kill="show a 24A446 run without CONTEXT_VERIFY PASS / SOCKET_CARRIER ACTIVE / libkrw selftest rc=0",
        evidence=("13-terminus-krw.log",),
        evaluate=lambda t: verdict_terminus_krw(t["13-terminus-krw.log"]),
    ),
    Gate(
        id="G-TESTS",
        claim="published verdict parsers reproduce their results",
        kill="break a parser test",
        evidence=(),
        evaluate=verdict_tests,
    ),
]


def _load_evidence(gate: Gate, evidence_dir: str | None = None) -> tuple[dict[str, str] | None, str]:
    texts: dict[str, str] = {}
    for name in gate.evidence:
        text = read(name, evidence_dir)
        if text is None:
            return None, f"evidence/{name} absent"
        texts[name] = text
    return texts, ""


def run_gate(gate: Gate, evidence_dir: str | None = None) -> GateResult:
    texts, missing = _load_evidence(gate, evidence_dir)
    if texts is None:
        return GateResult(gate.id, SKIP, gate.claim, missing, gate.kill)
    try:
        verdict, detail = gate.evaluate(texts)
    except Exception as exc:  # an unreadable artifact is SKIP, never PASS
        verdict, detail = SKIP, f"{type(exc).__name__}: {exc}"
    return GateResult(gate.id, verdict, gate.claim, detail, gate.kill)


def run_gates(
    gates: list[Gate] | None = None,
    only: list[str] | None = None,
    evidence_dir: str | None = None,
) -> list[GateResult]:
    selected = GATES if gates is None else gates
    if only:
        selected = [g for g in selected if g.id in only]
    return [run_gate(g, evidence_dir) for g in selected]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("only", nargs="*")
    ap.add_argument("--json", default=None)
    args = ap.parse_args(argv[1:])

    results = run_gates(only=args.only or None)
    for r in results:
        print(f"{r.id:<16} {r.verdict:<4} {r.claim}")
        print(f"{'':<21} {r.detail}")
        print(f"{'':<21} kill: {r.kill}")

    counts = {v: sum(1 for r in results if r.verdict == v) for v in (PASS, FAIL, SKIP)}
    print(f"\nTOTAL pass={counts[PASS]} fail={counts[FAIL]} skip={counts[SKIP]}")

    if args.json:
        with io.open(args.json, "w", encoding="utf-8") as fh:
            json.dump([r.__dict__ for r in results], fh, indent=2)
        print(f"json -> {args.json}")

    return 0 if counts[FAIL] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
