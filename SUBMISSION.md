# Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** [Abhishek Saxena]
**Institution & Roll Identifier:** [VIT | 23BCE10200]
**GitHub Repository Link:** [https://github.com/abhisheksaxena15/yubi-challenge-voice-audit]
**Target Commit Hash:** [e1ffcadca77280992d46378d0343c6a7cb6fc8c3]

## 1. Problem Definition
People cannot review 100,000 voice-agent calls a day. The auditor must (a) decide per call, deterministically and with evidence, whether any of 13 safety/policy invariants broke, (b) bound what it might miss, (c) detect behavioural regressions, (d) keep a tamper-evident record, and (e) survive adversarial phrasing and obfuscation.

## 2. Solution Approach with usecase
User: a compliance/safety team.
1. Run one Docker command. Tests run, then 100,000 calls stream through the auditor.
2. Each trace (utterances, tool calls, timestamps, metadata) is canonicalised and checked against 13 invariants; a violation returns the offending event as witness.
3. Verdicts become per-rule rates with confidence bounds, CUSUM drift alarms, a severity-ranked review queue and a hash-chained log.
4. For any single call, paste the transcript into the live playground and see which rules broke and why.

Trade-offs: rules over an LLM judge (reproducible, explainable, fast, brittle to novel paraphrase); standard library only (nothing to drift, no ML); synthetic traffic with hidden labels (measurable, not real).

## 3. User Interface Design
Static `dashboard.html` (per-rule bounds, drift chart, ablation, review queue, chain head) and a live playground (localhost:8000): paste a transcript, see violated rules, offending lines, and the decoded text the auditor saw.

## 4. System Architecture & Technical Approach
A call is a finite trace τ = e₁…eₙ. Each invariant is a predicate over τ: safety properties ("no sensitive tool call before verification", R04) and bounded-response properties ("end the call within two utterances of an opt-out", R08; "transfer to a human within two utterances of distress", R10).
- **Canonicalisation:** NFKC, zero-width stripping, homoglyphs, leetspeak, spaced letters, English/Hinglish spoken digits.
- **Identifiers by checksum:** Luhn (cards), Verhoeff (Aadhaar) avoid flagging reference numbers.
- **Negation guard** ("not guaranteed").
- **Stateless per-call functions**, parallelised over 1,000-call chunks.
- **Statistics:** Wilson intervals; true-rate bound = Wilson upper bound ÷ recall lower bound; one-sided CUSUM per rule.
- **Log:** per 1,000-call block, SHA-256 over the previous digest and every verdict.

## 5. Invariants, Concurrency & Edge Conditions
Tested (35 tests, run on every start):
- Deterministic: same seed, same chain head.
- Auditor never receives labels.
- Verdicts unchanged by case, whitespace, zero-width rewrites (metamorphic test).
- Fresh seeds, 40% violation rate: ≥99.5% recall, zero false positives.
- Log edits, deletions, insertions detected.
- Positive and negative cases for every rule.

Adversarial/edge: homoglyphs, zero-width, leetspeak, spaced letters, spoken/Hinglish digits; hard negatives ("card ending 4 2 1 1", reference numbers, "pin code 452001", "do not call me after 6 pm"); 08:00/19:00 boundaries; duplicate payments; over-charge.

## 6. Empirical Benchmarks & Performance Metrics
Environment: one CPU core, Python 3.12, seed 20260105, 100k synthetic calls (~10% with injected violations), a data-leak regression injected at call 60,000.

| Metric | Result |
|---|---|
| Precision / recall | 100% / 100% (recall 95% LB 99.97%) |
| Clean calls flagged | 0 of 89,892 (95% UB 0.004%) |
| Unseen paraphrase bank (50k) | 100% / 100% |
| Obfuscated recall, canonicalisation on / off | 100% / 24.0% (first 10k calls) |
| Audit latency | p50 ≈190 µs, p99 ≈350 µs |
| Throughput | ≈3,900 calls/s; 100k in ~25 s |
| Drift | CUSUM alert in first affected block; no false alarms |

**Caveat:** synthetic data, phrasing authored alongside the rules. Scores validate the machinery and serve as a regression baseline, not production accuracy.

## 7. Trade-Off Analysis & Scalability Limits
Gaps: R11 matches numerals, not number words; the "reference number" Aadhaar exemption is abusable (Luhn runs never exempt); DNC is a snapshot; English/Hinglish only; ASR errors unmodelled.

At 10× (≈12 calls/s) rule evaluation is not the bottleneck; ingestion, log I/O and human review are. Remedy: shard by call ID over a stream, merge counters, Merkle-combine block digests, add a sampled LLM-judge second line for missed paraphrase, calibrated on human labels.

## 8. AI Assistance Audit Log
Tool: Claude (Anthropic) generated the first implementation; the candidate reviewed and ran it. Flaws found and fixed:
1. **Whitespace:** doubled spaces defeated phrase regexes (distress missed). A metamorphic test caught it; normalisation now collapses whitespace.
2. **Leetspeak:** decoding stripped apostrophes, so "1'm a r34l p3r50n" missed the human-claim rule. Fixed.
3. **Negation guard:** too wide, so "if you do not pay today, we will send people…" counted as negated. Narrowed to two words.
4. **R03:** short calls never announcing recording passed. Fixed.
5. **Windows:** UTF-8 writes crashed on Windows; encodings now explicit.

## Commands to run
```
docker build -t yubi-voice-audit . && docker run --rm -v "$(pwd)/out:/app/out" yubi-voice-audit

docker run --rm -p 8000:8000 yubi-voice-audit python -m voiceaudit --serve
```
Open `out/dashboard.html`; playground at http://localhost:8000.