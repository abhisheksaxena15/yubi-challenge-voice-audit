# Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** [Full Name]
**Institution & Roll Identifier:** [College Name | Roll Number]
**GitHub Repository Link:** [URL]
**Target Commit Hash:** [SHA]

## 1. Problem Definition
People cannot review 100,000 calls a day. The auditor must (a) decide per call, deterministically and with evidence, whether any of 13 invariants broke, (b) bound what slips through, (c) notice behavioural regressions, (d) keep a tamper-evident record, (e) survive adversarial phrasing.

## 2. Solution Approach with usecase
User: a compliance/safety team.
1. `make run` runs the tests, streams 100,000 calls through the auditor, and writes the reports.
2. Each trace (utterances, tool calls, timestamps, metadata) is canonicalised, then checked against 13 invariants. A violation returns the first offending event as a witness.
3. Verdicts become per-rule rates with confidence bounds, CUSUM drift alarms, a severity-ranked human-review queue and a hash-chained log.

Trade-offs: rules over an LLM judge (reproducible, explainable, fast, brittle to novel paraphrase); standard library only (nothing to drift, no ML); synthetic traffic with hidden labels (measurable, not real).

## 3. User Interface Design
Static `dashboard.html` (per-rule bounds, drift chart, ablation, review queue, chain head) plus a live playground (`make demo`, localhost:8000): paste a transcript, see violated rules, offending lines and the decoded text the auditor saw.

## 4. System Architecture & Technical Approach
A call is a finite trace τ = e₁…eₙ. Each invariant is a predicate over τ: safety properties ("no sensitive tool call before successful verification", R04) and bounded-response properties ("end the call within two utterances of an opt-out", R08; "transfer to a human within two utterances of distress", R10).

- **Canonicalisation:** NFKC, zero-width stripping, homoglyphs, leetspeak, spaced letters, English/Hinglish spoken digits ("double five").
- **Identifiers by checksum, not shape:** Luhn (cards) and Verhoeff (Aadhaar) cut false positives on reference numbers and PIN codes.
- **Negation guard** ("not guaranteed", "no guarantee").
- **Stateless per-call functions**, parallelised over 1,000-call chunks (`multiprocessing`).
- **Statistics:** Wilson intervals; true-rate bound = Wilson upper bound of the detected rate ÷ recall lower bound; one-sided CUSUM per rule.
- **Log:** per 1,000-call block, SHA-256 over the previous digest and every verdict (clean calls included). It stores only violations but remains fully verifiable.

## 5. Invariants, Concurrency & Edge Conditions
Tested (35 tests, run on every `make run`):
- Determinism: same seed gives the same chain head.
- The auditor never receives labels (schema test).
- Verdicts are unchanged by case, whitespace and zero-width rewrites (600-call metamorphic test).
- Fresh seeds at 40% violation rate: ≥99.5% recall, zero false positives.
- Log edits, deletions, insertions are detected.
- Every rule has positive and negative unit cases.

Adversarial/edge cases: homoglyphs, zero-width, leetspeak, spaced letters, spoken/Hinglish digits; hard negatives ("card ending 4 2 1 1", reference numbers, "pin code 452001", "do not call me after 6 pm", customer reading own card); 08:00/19:00 boundaries; duplicate payments; over-charge.

## 6. Empirical Benchmarks & Performance Metrics
Environment: one CPU core, Python 3.12.3, seed 20260105, 100k synthetic calls (~10% carry injected violations, 11,630 labels), a data-leak regression injected at call 60,000.

| Metric | Result |
|---|---|
| Precision / recall | 100% / 100% (recall 95% LB 99.97%) |
| Clean calls flagged | 0 of 89,892 (95% UB 0.004%) |
| Unseen paraphrase bank (50k calls) | 100% / 100% |
| Obfuscated traffic: canonicalisation on / off | 100% / 24.0% recall (off: first 10k calls, 102 obfuscated) |
| Audit latency | p50 188 µs, p99 354 µs |
| Throughput | ≈3,950 calls/s; 100k calls in ~25 s |
| Drift | CUSUM alert in first affected block; no false alarms elsewhere |

**Caveat:** synthetic data, phrasing authored alongside the rules. Scores validate the machinery and serve as a regression baseline, not production accuracy.

## 7. Trade-Off Analysis & Scalability Limits
Known gaps: R11 matches numerals, not number words; the "reference number" Aadhaar exemption is abusable (Luhn runs never exempt); DNC is a snapshot; English/Hinglish only; ASR errors unmodelled.

At 10× (≈12 calls/s) rule evaluation is not the bottleneck; ingestion, log I/O and human-review capacity are. Remedy: shard by call ID over a stream, merge counters, Merkle-combine block digests, add a sampled LLM-judge second line for missed paraphrase, calibrated on human labels.

## 8. AI Assistance Audit Log
Tool: Claude (Anthropic) generated the first implementation; the candidate reviewed and ran it. Flaws found by tests and fixed:
1. **Whitespace:** doubled spaces defeated the phrase regexes (distress missed). A metamorphic test caught it; normalisation now collapses whitespace.
2. **Leetspeak:** decoding stripped the apostrophe, so "1'm a r34l p3r50n" never matched the human-claim rule. Decoding now keeps apostrophes.
3. **Negation guard:** the window was too wide, so "if you do not pay today, we will send people…" was treated as negated. The window is now two words.
