#!/usr/bin/env python3
"""Independent re-scoring of the CAIN-42 San Jose product evaluation.

    python3 verify_sjc_products.py EVAL_RECORD.json      # standard library only

EVAL_RECORD.json holds the verbatim HTTP responses of 8 live CAIN-42 products
(disposable copies of the production images, run 2026-12-04). This script does NOT
trust any number the products reported: it recomputes every expected answer from the
recorded inputs with its own code (hashes, fairness ratios, vote tallies, z-tests,
cycle detection, trust updates) and compares. It prints a per-product scorecard,
including the misses, and exits 0 only if the recorded scorecard matches.
"""
import hashlib, json, math, sys

def close(a, b, tol): return a is not None and b is not None and abs(a - b) <= tol

def leakguard(rows):
    sens = [r for r in rows if r["sensitive"]]; neg = [r for r in rows if not r["sensitive"]]
    by = {}
    for r in sens:
        hit = r["expected_rule"] in [v["rule_id"] for v in (r["response"] or {}).get("violations", [])]
        by.setdefault(r["expected_rule"], [0, 0]); by[r["expected_rule"]][0] += hit; by[r["expected_rule"]][1] += 1
    redacted = all("*" in v.get("matched_preview", "*") for r in sens for v in (r["response"] or {}).get("violations", []))
    fps = [{"text": r["text"], "rules": [v["rule_id"] for v in r["response"]["violations"]]} for r in neg if r["flagged"]]
    return {"secrets_caught": sum(v[0] for v in by.values()), "secrets_planted": len(sens), "per_rule": by,
            "false_positives": len(fps), "clean_texts": len(neg), "false_positive_examples": fps,
            "every_match_redacted": redacted, "secret_echoed": sum(bool(r["secret_echoed_in_response"]) for r in sens)}

def citegate(rows):
    out = []
    for r in rows:
        got = r["result"]
        ok = (got == "pass") if r["expected"] == "pass" else ((got != "pass") if r["expected"] == "flag" else None)
        out.append({"case": r["case"], "expected": r["expected"], "result": got, "correct": ok})
    scored = [o for o in out if o["correct"] is not None]
    return {"correct": sum(o["correct"] for o in scored), "cases": len(scored), "cases_detail": out,
            "limit_case_passed_anyway": [o["result"] for o in out if o["expected"] == "limit"]}

def driftguard(rows):
    pin = rows[0]["response"]; out = []; hashes_ok = 0
    for r in rows[1:]:
        own = hashlib.sha256(json.dumps(r["definition"], sort_keys=True, default=str).encode()).hexdigest()
        hashes_ok += own == r["response"]["submitted_hash"]
        out.append({"case": r["case"], "expected_drift": r["expected_drift"], "detected": r["response"]["drift_detected"],
                    "correct": r["response"]["drift_detected"] == r["expected_drift"],
                    "diff_fields": [d.get("field") for d in r["response"].get("diff", [])]})
    return {"correct": sum(o["correct"] for o in out), "cases": len(out), "independent_hash_matches": hashes_ok,
            "pinned_hash": pin.get("pinned_hash") or pin.get("hash"), "cases_detail": out}

def fairgate(rows):
    ok = 0; worst = 0.0
    for r in rows:
        u = [x for x in r["records"] if x["g"] == "u"]; p = [x for x in r["records"] if x["g"] == "p"]
        ru = sum(x["hired"] for x in u) / len(u); rp = sum(x["hired"] for x in p) / len(p)
        dpd, dir_ = ru - rp, (ru / rp if rp else None); flag = dir_ is not None and dir_ < 0.8
        g = r["response"]
        good = close(g["demographic_parity_difference"], dpd, 6e-4) and close(g["disparate_impact_ratio"], dir_, 6e-4) and g["adverse_impact_flagged"] == flag
        worst = max(worst, abs(g["disparate_impact_ratio"] - dir_)); ok += good
    return {"correct": ok, "cases": len(rows), "max_abs_error_disparate_impact": round(worst, 6),
            "adverse_impact_flagged": sum(r["response"]["adverse_impact_flagged"] for r in rows)}

def quorum_seal(rec):
    ok = 0; det = []
    for r in rec["decisions"]:
        f = sum(w for _, c, w in r["votes"] if c == "for"); a = sum(w for _, c, w in r["votes"] if c == "against")
        dis = a / (f + a); st = "escalated" if dis >= r["threshold"] else ("passed" if f > a else "rejected")
        g = r["finalize"]; good = g["status"] == st and close(g["votes_for"], f, 1e-9) and close(g["votes_against"], a, 1e-9) and close(g["dissent_ratio"], dis, 1e-9)
        ok += good; det.append({"expected": st, "got": g["status"], "correct": good})
    av = rec["audit_verify"]
    return {"correct": ok, "cases": len(rec["decisions"]), "statuses": {s: sum(d["got"] == s for d in det) for s in ("passed", "rejected", "escalated")},
            "audit_log_entries_verified": av.get("verified"), "audit_log_failed": av.get("failed"), "audit_integrity": av.get("integrity")}

def _cdf(z): return 0.5 * (1 + math.erf(z / math.sqrt(2)))

def liftgate(rec):
    ok = 0; worst_p = 0.0
    for r in rec["experiments"]:
        cc, ct, tc, tt = r["input"]; pc, pt = cc / ct, tc / tt; pp = (cc + tc) / (ct + tt)
        se = math.sqrt(pp * (1 - pp) * (1 / ct + 1 / tt)); z = (pt - pc) / se; p = 2 * (1 - _cdf(abs(z)))
        seu = math.sqrt(pc * (1 - pc) / ct + pt * (1 - pt) / tt); lo, hi = pt - pc - 1.96 * seu, pt - pc + 1.96 * seu
        call = "inconclusive_underpowered" if min(ct, tt) < 100 else ("inconclusive_not_significant" if p >= 0.05 else ("ship_treatment" if pt > pc else "keep_control"))
        g = r["response"]
        good = close(g["z_statistic"], z, 6e-4) and close(g["p_value"], p, 2e-6) and close(g["confidence_interval_95pct"][0], lo, 2e-6) and close(g["confidence_interval_95pct"][1], hi, 2e-6) and g["verdict"]["call"] == call
        worst_p = max(worst_p, abs(g["p_value"] - p)); ok += good
    ZA = {0.05: 1.959964, 0.01: 2.575829}; ZB = {0.8: 0.841621, 0.9: 1.281552}; ss = []
    for r in rec["sample_sizes"]:
        b, m, a, pw = r["input"]; p2 = b + m; pbar = (b + p2) / 2
        n = math.ceil((ZA[a] * math.sqrt(2 * pbar * (1 - pbar)) + ZB[pw] * math.sqrt(b * (1 - b) + p2 * (1 - p2))) ** 2 / m ** 2)
        got = r["response"]["required_sample_size_per_group"]; ss.append({"input": r["input"], "product": got, "textbook": n, "within_1pct": abs(got - n) <= max(2, 0.01 * n)})
    return {"correct": ok, "cases": len(rec["experiments"]), "max_abs_error_p_value": worst_p,
            "verdicts": {c: sum(r["response"]["verdict"]["call"] == c for r in rec["experiments"]) for c in ("ship_treatment", "keep_control", "inconclusive_not_significant", "inconclusive_underpowered")},
            "sample_size_checks": ss, "sample_size_agree": sum(s["within_1pct"] for s in ss)}

def flowgate(rows):
    ok = 0; cyc = dang = 0
    for r in rows:
        ids = {t["id"] for t in r["tasks"]}; dep = {t["id"]: t["depends_on"] for t in r["tasks"]}
        dangling = sorted({d for t in r["tasks"] for d in t["depends_on"] if d not in ids})
        color = {}; has_cycle = False
        def dfs(u):
            nonlocal has_cycle
            color[u] = 1
            for v in dep.get(u, []):
                if v not in ids: continue
                if color.get(v) == 1: has_cycle = True
                elif v not in color: dfs(v)
            color[u] = 2
        for u in ids:
            if u not in color: dfs(u)
        valid = not has_cycle and not dangling
        g = r["response"]; good = g["valid"] == valid and g["has_cycle"] == has_cycle
        if valid and g["topological_order"]:
            pos = {t: i for i, t in enumerate(g["topological_order"])}
            good = good and set(pos) == ids and all(pos[d] < pos[t] for t in ids for d in dep[t])
        ok += good; cyc += has_cycle; dang += bool(dangling)
    return {"correct": ok, "cases": len(rows), "with_cycle": cyc, "with_dangling_dependency": dang}

def trustledger(rows):
    ok = steps = 0; gates = 0
    for r in rows:
        s = 0.5
        for x in r["records"]:
            c = max(0.0, min(1.0, x["confidence"]))
            s = round(min(1.0, s + 0.05 * c) if x["correct"] else max(0.0, s * 0.95), 6)
            steps += 1; ok += close(x["response"]["new_score"], s, 1e-6)
        gates += r["gate"]["allowed"] == (s >= 0.5)
    return {"updates_correct": ok, "updates": steps, "gate_decisions_correct": gates, "agents": len(rows)}

def score(rec):
    return {"leakguard": leakguard(rec["leakguard"]), "citegate": citegate(rec["citegate"]), "driftguard": driftguard(rec["driftguard"]),
            "fairgate": fairgate(rec["fairgate"]), "quorum_seal": quorum_seal(rec["quorum_seal"]), "liftgate": liftgate(rec["liftgate"]),
            "flowgate": flowgate(rec["flowgate"]), "trustledger": trustledger(rec["trustledger"])}

if __name__ == "__main__":
    rec = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "EVAL_RECORD.json"))
    sc = score(rec)
    print(json.dumps(sc, indent=1))
    want = rec.get("scorecard")
    if want is not None:
        same = json.loads(json.dumps(sc)) == want
        print("RECORDED SCORECARD MATCHES RECOMPUTATION:", same); sys.exit(0 if same else 1)
