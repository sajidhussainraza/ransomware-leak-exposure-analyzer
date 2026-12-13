#!/usr/bin/env python3
# Ransomware Leak Exposure Analyzer: score double-extortion leak risk from a
# declared external exposure inventory. No scraping, no network, no probing:
# it only reads the JSON inventory you declare.
import argparse, csv, io, json, math, sys
from pathlib import Path

DESCRIPTION = "Score double-extortion data-leak risk from a declared external exposure inventory (no scraping)."
EXPOSURE = {"internet": 24, "partner": 14, "internal": 5}
CLASSIFICATION = {"public": 0, "internal": 8, "confidential": 14, "regulated": 24}
EXPOSURE_FACTOR = {"public": 0.1, "internal": 0.5, "confidential": 1.0, "regulated": 1.0}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

def _bool(item, key, subject):
    v = item.get(key, False)
    if not isinstance(v, bool):
        raise ValueError(f"{subject}: '{key}' must be true or false")
    return v

def _num(item, key, subject, minimum=0):
    v = item.get(key)
    if v is None:
        return None
    if not isinstance(v, (int, float)) or isinstance(v, bool) or v < minimum:
        raise ValueError(f"{subject}: '{key}' must be a number >= {minimum} or null")
    return v

def audit(data):
    if not isinstance(data, dict):
        raise ValueError("input must be a JSON object")
    org = data.get("organization", "Unnamed organization")
    if not isinstance(org, str) or not org.strip():
        raise ValueError("'organization' must be a non-empty string")
    assets = data.get("assets")
    if not isinstance(assets, list) or not assets:
        raise ValueError("'assets' must be a non-empty list")
    findings, details, seen, risks = [], [], set(), []
    def add(sev, subj, fid, title, detail, fix):
        findings.append({"severity": sev, "subject": subj, "id": fid,
                         "title": title, "detail": detail, "fix": fix})
    for i, a in enumerate(assets):
        if not isinstance(a, dict):
            raise ValueError(f"assets[{i}] must be an object")
        aid = a.get("id")
        if not isinstance(aid, str) or not aid.strip():
            raise ValueError(f"assets[{i}]: 'id' must be a non-empty string")
        if aid in seen:
            raise ValueError(f"duplicate asset id: {aid}")
        seen.add(aid)
        exposure = a.get("exposure")
        if exposure not in EXPOSURE:
            raise ValueError(f"{aid}: 'exposure' must be one of {sorted(EXPOSURE)}")
        classification = a.get("data_classification")
        if classification not in CLASSIFICATION:
            raise ValueError(f"{aid}: 'data_classification' must be one of {sorted(CLASSIFICATION)}")
        records = _num(a, "records", aid) or 0
        retention = _num(a, "retention_days", aid)
        reviewed = _num(a, "last_reviewed_days_ago", aid)
        encrypted = _bool(a, "encryption_at_rest", aid)
        logged = _bool(a, "access_logging", aid)
        dlp = _bool(a, "dlp_monitored", aid)
        owner = a.get("owner")
        if owner is not None and not isinstance(owner, str):
            raise ValueError(f"{aid}: 'owner' must be a string or null")
        sensitive = classification in ("confidential", "regulated")
        risk = EXPOSURE[exposure] * EXPOSURE_FACTOR[classification] + CLASSIFICATION[classification]
        # Record volume: log scale, capped, only matters for sensitive data
        if sensitive and records:
            risk += min(15.0, 2.0 * math.log10(records + 1))
        if sensitive and not encrypted:
            risk += 8
            add("high", aid, "unencrypted-sensitive-data",
                f"{classification} data is not encrypted at rest",
                "Stolen storage or snapshots are immediately readable leak material.",
                "Enable encryption at rest with keys held outside this asset.")
        if sensitive and not logged:
            risk += 8
            add("high", aid, "no-access-logging",
                "No access logging on sensitive data",
                "Bulk reads before encryption would be invisible, so a leak could not be scoped or disproved.",
                "Log every read/export to a SIEM and alert on bulk access.")
        if sensitive and exposure != "internal" and not dlp:
            risk += 8
            add("high", aid, "no-dlp-on-external-path",
                "Sensitive data reachable externally with no DLP monitoring",
                "Exfiltration to an attacker staging point has no tripwire on this path.",
                "Put DLP/egress monitoring on this path and alert on large outbound transfers.")
        if exposure == "internet" and sensitive:
            add("critical" if classification == "regulated" else "high", aid,
                "sensitive-data-internet-facing",
                f"{classification} data sits on an internet-facing asset",
                "This is prime double-extortion material: reachable, valuable, and publishable.",
                "Move the data behind authentication and network controls, or remove it from this asset entirely.")
        if retention is None and sensitive:
            risk += 4
            add("medium", aid, "no-retention-limit", "No retention limit declared",
                "Data kept forever is data available to leak forever.",
                "Set a retention limit and delete or archive beyond it.")
        elif retention is not None and retention > 730 and sensitive:
            risk += 4
            add("medium", aid, "long-retention",
                f"Sensitive data retained {retention:g} days",
                "Long retention multiplies the records a single leak can publish.",
                "Shorten retention to the legal/business minimum and purge the backlog.")
        if not owner:
            risk += 4
            add("medium", aid, "no-owner", "No accountable owner",
                "Unowned exposure is never reviewed, patched or removed.",
                "Assign a named owner responsible for this asset and its data.")
        if reviewed is None or reviewed > 180:
            risk += 4
            add("low", aid, "stale-review", "Exposure not reviewed in over 180 days",
                "Stale inventory entries hide new data and new reachability.",
                "Review this asset now and put it on a 90-day review cycle.")
        risk = min(100.0, risk)
        risks.append(risk)
        details.append({"id": aid, "score": round(100.0 - risk, 1),
                        "label": f"{exposure}/{classification}"})
    # Safety score: worst asset dominates, average tempers it. One publishable
    # regulated store is enough leverage for double extortion.
    blended_risk = 0.6 * max(risks) + 0.4 * (sum(risks) / len(risks))
    score = round(max(0.0, min(100.0, 100.0 - blended_risk)), 1)
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["subject"], f["id"]))
    verdict = ("LOW-LEAK-RISK" if score >= 90 else "GUARDED" if score >= 75 else
               "EXPOSED" if score >= 60 else "HIGH-LEAK-RISK" if score >= 40 else "CRITICAL")
    return {"tool": "ransomware-leak-exposure-analyzer", "version": "1.0.0",
            "title": "Ransomware Leak Exposure Analyzer", "organization": org,
            "score": score, "grade": grade_for(score), "verdict": verdict,
            "item_count": len(assets), "details": details, "findings": findings}

def grade_for(score):
    return "A" if score>=90 else "B" if score>=75 else "C" if score>=60 else "D" if score>=40 else "F"

def render_text(r):
    lines=[r["title"], "="*len(r["title"]),
           f'Organization: {r["organization"]}',
           f'Score: {r["score"]:.1f}/100  Grade: {r["grade"]}  Verdict: {r["verdict"]}',
           f'Items assessed: {r["item_count"]}  Findings: {len(r["findings"])}', ""]
    if r["details"]:
        lines.append("Item scores:")
        for d in r["details"]:
            lines.append(f'  - {d["id"]}: {d["score"]:.1f}/100 ({d["label"]})')
        lines.append("")
    if not r["findings"]:
        lines.append("No findings. Declared posture passes every check in this tool.")
    else:
        lines.append("Findings (most severe first):")
        for f in r["findings"]:
            lines.append(f'[{f["severity"].upper()}] {f["subject"]}: {f["title"]}')
            lines.append(f'  {f["detail"]}')
            lines.append(f'  Fix: {f["fix"]}')
    lines += ["", "Note: declared-data audit only. Verify declarations against the live system before acting."]
    return "\n".join(lines)+"\n"

def render_csv(r):
    out=io.StringIO(); w=csv.writer(out)
    w.writerow(["severity","subject","finding_id","title","detail","fix","score","grade","verdict"])
    if not r["findings"]:
        w.writerow(["pass","","","No findings","","",r["score"],r["grade"],r["verdict"]])
    for f in r["findings"]:
        w.writerow([f["severity"],f["subject"],f["id"],f["title"],f["detail"],f["fix"],r["score"],r["grade"],r["verdict"]])
    return out.getvalue()

def render(r, fmt):
    if fmt=="json": return json.dumps(r, indent=2)+"\n"
    if fmt=="csv": return render_csv(r)
    return render_text(r)

def main(argv=None):
    ap=argparse.ArgumentParser(description=DESCRIPTION)
    ap.add_argument("input", help="Path to declared JSON input")
    ap.add_argument("--format", choices=["text","json","csv"], default="text")
    ap.add_argument("--output", help="Write report to this file instead of stdout")
    ap.add_argument("--fail-below", type=float, default=None, metavar="SCORE",
                    help="Exit 1 if score is below SCORE (CI gate)")
    args=ap.parse_args(argv)
    if args.fail_below is not None and not (0 <= args.fail_below <= 100):
        print("error: --fail-below must be between 0 and 100", file=sys.stderr); return 2
    try:
        data=json.loads(Path(args.input).read_text(encoding="utf-8"))
        report=audit(data)
    except FileNotFoundError:
        print(f"error: input file not found: {args.input}", file=sys.stderr); return 2
    except json.JSONDecodeError as e:
        print(f"error: invalid JSON: {e}", file=sys.stderr); return 2
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    text=render(report, args.format)
    if args.output:
        try: Path(args.output).write_text(text, encoding="utf-8")
        except OSError as e:
            print(f"error: cannot write output: {e}", file=sys.stderr); return 2
    else:
        sys.stdout.write(text)
    if args.fail_below is not None and report["score"] < args.fail_below:
        return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
