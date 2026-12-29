# Architecture deepening analysis

Run on 2026-12-29 with the `architecture-deepening` skill. Scope: the `tools/` package and the way
gates consume evidence.

## Phase 1 — EXPLORE: shallowness signals

| Module | Depth score | Shallowness signal | Seam | Leverage |
|---|---|---|---|---|
| `tools/gate.py` | **HIGH** | (1) `g_bytestream_write` and `g_bytestream_read` re-implement line parsing that already lives in `tools/bytestream_verdict.py` (`parse_w_line`, `RC_WRITE_REFUSED`, `summarise`); (2) `g_ave2` re-implemented the `n=/set=` regex while `tools/ave2_checks.py` owns `parse_sets`/`accepted`/`overflow_reachable`; (3) each gate function hard-codes its evidence filename and reads from `evidence/`; (4) adding a gate means editing a function plus the `GATES` tuple; (5) `tests/` had no tests for `gate.py`. | Data + protocol seam: evidence text → pure evaluator → `(verdict, detail)`; registry of `Gate` objects. | All 6 gates (5 existing + new `G-TERMINUS-KRW`), every future closure with a log file. |
| `tools/sanitize_evidence.py` | **MEDIUM** | Redaction and keep-prefix policy exist only as CLI flags / module constants (`DEFAULT_PREFIXES`, `REDACT`, lines 25–42). New evidence required 15 `--keep-prefix` flags on the command line; the policy is not named, not in the repository, and has no tests. | Policy/data seam: a named sanitization policy object (prefixes + contains + redaction rules) instead of ad-hoc flags. | Every new evidence log; reproducibility of published excerpts. |
| `tools/bytestream_verdict.py` | **MEDIUM** | `parse_e_line` and `parse_w_line` (lines 87 and 146) duplicate `key=value` splitting with different int/hex conversion tables; CLI formatting lives in `main` (line 208); gate consumed none of `summarise`/`verdict` before this change. | Protocol seam: a shared key/value line parser parameterised by int/hex keys; gate evaluators call `summarise`/`verdict`. | 2 gate paths + 27 tests. |
| `tools/iosurf_dispatch.py` | **LOW-MEDIUM** | Pure helpers `decode_ptr` (line 90), `read_row` (line 99), `_plausible` (line 106) have no tests; CLI needs a local kext artifact and is not exercised by `pytest`. | Testing seam: importable pure functions with pinned fixtures. | One branch (docs/11); no change in this update. |
| `tools/ave2_checks.py` | **LOW** | Already deep: 9 small pure functions, every one covered by value-pinning tests in `tests/test_ave2_checks.py`; callers only need domain concepts (`accepted`, `overflow_reachable`), not regexes. | None needed. | 14 tests; unchanged except `parse_set_rows` extraction. |

### Why `gate.py` is the top candidate

The gate is the repository's central contract: every closure claim is supposed to be re-checked by it.
Yet before this change it mixed three responsibilities in one file: file access, log interpretation, and
CLI rendering. The interpretation was duplicated from two modules that already had tests.
The new Terminus evidence made the cost concrete: adding `G-TERMINUS-KRW` required a place to
register a new evaluator without growing the monolith, and without duplicating its markers in
both a function and the registry.

## Phase 2 — PRESENT CANDIDATES: interface alternatives

### Candidate A: `tools/gate.py` (selected)

**Alternative A1 (implemented): typed registry + pure evaluators.**
- New types: `GateResult` (`id`, `verdict`, `claim`, `detail`, `kill`) and `Gate` (`id`, `claim`,
  `kill`, `evidence` tuple, `evaluate(texts) -> (verdict, detail)`).
- Evidence reading is isolated in `_load_evidence(gate, evidence_dir)`; a missing file returns
  `SKIP` and an evaluator exception is also `SKIP`, never `PASS`.
- `run_gates(gates=None, only=None, evidence_dir=None)` is the programmatic API.
  `main()` only formats results and counts.
- Pure verdicts `verdict_bytestream_write`, `verdict_bytestream_read`, `verdict_ave2`,
  `verdict_ifaddr`, `verdict_terminus_krw`, `verdict_tests` accept text (or nothing) and return a
  pair. `gate.py` imports `accepted`/`overflow_reachable` from `tools.ave2_checks` and
  `parse_w_line`/`RC_WRITE_REFUSED` from `tools.bytestream_verdict`.
- Deletion test: the gate functions no longer contain `os.path.join(ROOT, "evidence", ...)` or
  file reads; main no longer contains per-gate logic; adding a gate is one `Gate(...)` entry
  plus one pure function; tests can feed literal log text and pin exact output.
- Trade-offs: a small amount of indirection (dataclasses + registry) and the existing detail
  strings must stay stable. All 5 pre-existing gate detail strings are covered by
  `tests/test_gate.py` and matched exactly before/after.

**Alternative A2 (not implemented): full per-gate classes with an `EvidenceStore` object.**
- Each gate becomes a class with `load()` and `check()`, and a store handles caching/redaction.
- Deletion test: same as A1, plus lazy evidence loading.
- Trade-offs: more code for 6 gates; no current need for caching or lazy loading.
  Revisit if the registry exceeds ~10 gates or gates need cross-file dependencies.

**Alternative A3 (not implemented): leave `gate.py` as-is and only append `g_terminus_krw`.**
- Deletion test: none; duplicate parsing and hard-coded paths remain; tests still cannot call
  one evaluator with literal text without touching the filesystem.
- Trade-offs: smallest diff, but the architecture-deepening finding would remain unresolved.

### Candidates B and C (deferred, need owner confirmation)

- **B — `tools/sanitize_evidence.py` policy object.** Replace the 15-flag invocation with named
  policies (for example `terminus-krw`) in the repository, add tests for redaction and BLOB
  dropping. Deletion test: doc commands shrink to `--policy terminus-krw`; same output is
  reproducible. Trade-off: new concept in CLI; old flags kept for compatibility.
- **C — shared key/value parser in `tools/bytestream_verdict.py`.** Extract the duplicated
  splitting in `parse_e_line`/`parse_w_line`. Deletion test: both functions become 3-line
  wrappers around one parser; tests already cover the resulting dictionaries.
- **D — tests for `tools/iosurf_dispatch.py` pure helpers.** Add a synthetic Mach-O fixture for
  `decode_ptr`/`read_row`/`_plausible`. No production code change.

## Phase 3 — DESIGN CONVERSATION: decision

### Deepening Decision: tools/gate.py

**Current interface (before):** CLI `python tools/gate.py [ids] [--json path]`; functions `g_*`
read `evidence/<hard-coded name>` and return `(verdict, detail)`; `GATES` is a list of 4-tuples.

**Proposed interface (after):** same CLI; plus importable `Gate`, `GateResult`, `run_gates()`,
and pure `verdict_*` functions. `Gate.evidence` names the files; `Gate.evaluate` receives
`{filename: text}` and knows nothing about paths.

**What moves behind the interface:** evidence-path resolution, SKIP/exception handling, gate
registration, and reuse of the existing parser modules. `main()` only renders.

**Deletion test:** removed per-gate file I/O and per-gate CLI plumbing; tests no longer need the
real evidence directory to exercise verdict logic (and use `tempfile.TemporaryDirectory()` only to
prove the SKIP path).

**Migration path:** in-place refactor of `tools/gate.py`; no CLI or JSON schema change; all
previous gate output strings preserved; new gate added to the same registry.

**Trade-offs accepted:** slightly more lines in `gate.py` (dataclasses, registry, helpers) in
exchange for one place to add a gate and testable pure logic.

**Next step:** candidates B/C/D are left as proposals; owner can pick them later if needed.

## Verification of this change

- `python tools/gate.py` → `TOTAL pass=6 fail=0 skip=0`, exit 0.
- `python -m pytest -q` → 55 passed (42 pre-existing + 13 new gate tests).
- New gate output:
  ```
  G-TERMINUS-KRW   PASS Terminus / ANE F2 reaches kernel R/W on 24A446 and its selftest passes
                        markers=9/9 slide=0x30840000 kbase=0xfffffff037844000 panic_lines=0
  ```
