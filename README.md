# TrustLedger — CAIN-42

**A deterministic trust score per agent, and a gate that blocks agents that keep being wrong.**

**CAIN-42 is an experimental research platform for governed recursive self-improvement (RSI). RSI beyond first-order gains is not shown.**
TrustLedger is one of the gates. Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism) · **AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

Correct actions earn trust in proportion to the confidence claimed; wrong ones decay it multiplicatively. A pre-action gate allows an agent only above a threshold. No learned model — a ledger anyone can audit.

It runs in production on the **San Jose node** of the CAIN-42 cluster. List price: $349 one-time self-hosted licence.

## Measured on 2026-12-04 — check it yourself in 10 seconds

We started a disposable copy of the **production image** (fresh database, no customer data) and sent it inputs whose right answers we computed independently. Every response is recorded verbatim in `EVAL_RECORD.json`.

| Test | Result |
|---|---|
| Agents with random correct/wrong histories | **16** |
| Score updates matching our independent replay | **235/235** |
| Gate decisions correct | **16/16** |

```bash
git clone --depth 1 https://github.com/cainstudio/cain-42-trustledger && cd cain-42-trustledger
python3 verify_sjc_products.py EVAL_RECORD.json     # standard library only
```

`verify_sjc_products.py` trusts no number the product reported. It recomputes every expected answer from the recorded inputs with its own code — hashes, fairness ratios, vote tallies, z-tests, cycle detection, trust updates — and ends with `RECORDED SCORECARD MATCHES RECOMPUTATION: True`. The same record covers all eight San Jose products: LeakGuard, CiteGate, DriftGuard, FairGate, QuorumSeal, LiftGate, FlowGate, TrustLedger.

`probe_sjc_products.py` is the exact test client we ran (seed `20261204`). It needs a licensed instance to re-run live.

## Honest status
- Black-box test of one disposable copy on one host, by the CAIN-42 team. Not an independent audit.
- The product's source code is not published (FIRME AI CORPORATION IP). You verify its **behaviour**, not its code.
- The verifier proves the recorded responses agree with independent arithmetic. It cannot prove the record was not edited before publication; the record's SHA-256 is in `SHA256SUMS`, and the full run can be repeated against any licensed instance.
- No paying-customer, certification or third-party claim is made here.
