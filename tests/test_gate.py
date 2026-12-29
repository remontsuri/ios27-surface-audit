"""Tests for tools/gate.py.

Expected details are literal values measured from the published evidence; they are not
re-derived by calling the gate under test.
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tools.gate import (  # noqa: E402
    FAIL,
    PASS,
    SKIP,
    GATES,
    Gate,
    read,
    run_gate,
    run_gates,
    verdict_ave2,
    verdict_bytestream_read,
    verdict_bytestream_write,
    verdict_ifaddr,
    verdict_terminus_krw,
)


def test_published_bytestream_write_evidence_passes():
    assert verdict_bytestream_write(read("02-bytestream-write.log")) == (
        PASS, "refused=10 read_only_fds=1 successful_writes=0")


def test_bytestream_write_fails_when_a_write_succeeds():
    line = "W|own|own|opts=0x201|direct_errno=0|fd=3|fl=0x1|wr=10|w_errno=0|size=0\n"
    assert verdict_bytestream_write(line) == (
        FAIL, "refused=0 read_only_fds=0 successful_writes=1")


def test_published_bytestream_read_evidence_passes():
    assert verdict_bytestream_read(read("02-bytestream-read.log")) == (
        PASS, "vended=5 refused=5 secret_leaks=none")


def test_bytestream_read_fails_when_keychain_is_vended():
    text = "keychain.sqlite: VENDED fd=3 size=1\nTRAV TCC: refused code=-12203\n"
    assert verdict_bytestream_read(text) == (
        FAIL, "vended=1 refused=1 secret_leaks=['keychain.sqlite']")


def test_published_ave2_evidence_passes():
    assert verdict_ave2(read("03-ave2-capacity.log")) == (
        PASS, "rows=72 accepted=0 accepted_above_capacity=none")


def test_ave2_fails_when_count_above_capacity_is_accepted():
    assert verdict_ave2("A_normal n=9 set=0\n") == (
        FAIL, "rows=1 accepted=1 accepted_above_capacity=[9]")


def test_published_ifaddr_evidence_passes():
    assert verdict_ifaddr(read("04-interface-lengths.log")) == (
        PASS, "interfaces=31 max_alen=6 over_8=0")


def test_published_terminus_krw_evidence_passes():
    assert verdict_terminus_krw(read("13-terminus-krw.log")) == (
        PASS, "markers=9/9 slide=0x30840000 kbase=0xfffffff037844000 panic_lines=0")


def test_terminus_krw_fails_when_selftest_marker_missing():
    text = read("13-terminus-krw.log").replace("(ds) libkrw selftest rc=0\n", "")
    verdict, detail = verdict_terminus_krw(text)
    assert verdict == FAIL
    assert detail == ("markers=8/9 slide=0x30840000 kbase=0xfffffff037844000 "
                       "panic_lines=0 missing=(ds) libkrw selftest rc=0")


def test_terminus_krw_fails_on_panic_line():
    text = read("13-terminus-krw.log") + "panic(cpu 0 caller 0xfffffff007d00000)\n"
    assert verdict_terminus_krw(text) == (
        FAIL, "markers=9/9 slide=0x30840000 kbase=0xfffffff037844000 panic_lines=1")


def test_gate_registry_ids_and_order_are_pinned():
    assert [g.id for g in GATES] == [
        "G-112706-WRITE", "G-112706-READ", "G-AVE2", "G-RTM",
        "G-TERMINUS-KRW", "G-TESTS",
    ]
    # G-TESTS runs pytest; running it from inside pytest would recurse, so the
    # registry test evaluates every evidence gate except G-TESTS.
    evidence_gate_ids = [g.id for g in GATES if g.id != "G-TESTS"]
    results = run_gates(only=evidence_gate_ids)
    assert [r.id for r in results] == evidence_gate_ids
    assert [r.verdict for r in results] == [PASS] * 5
    krw = [r for r in results if r.id == "G-TERMINUS-KRW"][0]
    assert krw.detail == "markers=9/9 slide=0x30840000 kbase=0xfffffff037844000 panic_lines=0"


def test_missing_evidence_is_skip_not_pass():
    with tempfile.TemporaryDirectory() as td:
        results = run_gates(only=["G-TERMINUS-KRW"], evidence_dir=td)
    assert [(r.id, r.verdict, r.detail) for r in results] == [
        ("G-TERMINUS-KRW", SKIP, "evidence/13-terminus-krw.log absent"),
    ]


def test_evaluator_exception_is_skip_not_pass():
    def boom(_texts):
        raise ValueError("boom")

    gate = Gate(id="G-X", claim="x", kill="y", evidence=(), evaluate=boom)
    r = run_gate(gate)
    assert (r.id, r.verdict, r.detail) == ("G-X", SKIP, "ValueError: boom")
