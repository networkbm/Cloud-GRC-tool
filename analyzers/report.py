"""
CloudGRC assessment report — turns raw PASS/FAIL/N-A results into:

  1. a summary + per-control compliance rollup,
  2. an audit deliverable on disk (assessment.json + assessment.csv),
  3. per-resource verdicts annotated back into each evidence file.

All three surfaces read from the same result list produced by analyzers.checks.
"""

import csv
import json
from pathlib import Path
from datetime import datetime, timezone


SEV_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

NIST_FAMILIES = {
    "AC": "Access Control",
    "AU": "Audit and Accountability",
    "CA": "Assessment, Authorization, and Monitoring",
    "CM": "Configuration Management",
    "CP": "Contingency Planning",
    "IA": "Identification and Authentication",
    "IR": "Incident Response",
    "RA": "Risk Assessment",
    "SC": "System and Communications Protection",
    "SI": "System and Information Integrity",
}


def _family(control: str) -> str:
    return control.split("-")[0].strip()


def summarize(results: list) -> dict:
    passed = sum(1 for r in results if r["status"] == "PASS")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    na = sum(1 for r in results if r["status"] == "N/A")
    evaluated = passed + failed
    return {
        "total_checks": len(results),
        "passed": passed,
        "failed": failed,
        "not_applicable": na,
        "compliance_rate": round(passed / evaluated, 4) if evaluated else None,
        "by_severity": {
            sev: sum(1 for r in results if r["status"] == "FAIL" and r["severity"] == sev)
            for sev in SEV_LEVELS
        },
    }


def by_control(results: list) -> dict:
    """Roll results up per NIST control, sorted by worst compliance first."""
    controls = {}
    for r in results:
        d = controls.setdefault(r["control"], {"passed": 0, "failed": 0, "na": 0})
        if r["status"] == "PASS":
            d["passed"] += 1
        elif r["status"] == "FAIL":
            d["failed"] += 1
        else:
            d["na"] += 1

    for d in controls.values():
        ev = d["passed"] + d["failed"]
        d["compliance_rate"] = round(d["passed"] / ev, 4) if ev else None

    def sort_key(item):
        rate = item[1]["compliance_rate"]
        return (rate if rate is not None else 2, item[0])

    return dict(sorted(controls.items(), key=sort_key))


def by_family(results: list) -> dict:
    """Roll results up per NIST 800-53 control family (AC, AU, IA, SC, …)."""
    families = {}
    for r in results:
        fam = _family(r["control"])
        d = families.setdefault(fam, {
            "name": NIST_FAMILIES.get(fam, "Other"),
            "controls": set(), "passed": 0, "failed": 0, "na": 0,
        })
        d["controls"].add(r["control"])
        if r["status"] == "PASS":
            d["passed"] += 1
        elif r["status"] == "FAIL":
            d["failed"] += 1
        else:
            d["na"] += 1

    for d in families.values():
        ev = d["passed"] + d["failed"]
        d["compliance_rate"] = round(d["passed"] / ev, 4) if ev else None
        d["controls"] = sorted(d["controls"])

    return dict(sorted(families.items()))


def write_assessment(output_dir: Path, results: list):
    """Write assessment.json and assessment.csv to the evidence directory."""
    report = {
        "tool": "CloudGRC",
        "version": "1.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summarize(results),
        "by_family": by_family(results),
        "by_control": by_control(results),
        "results": results,
    }

    json_path = output_dir / "assessment.json"
    with open(json_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    csv_path = output_dir / "assessment.csv"
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["status", "severity", "cloud", "category",
                         "control", "resource", "check", "detail"])
        for r in results:
            writer.writerow([
                r["status"], r.get("severity") or "", r["cloud"], r["category"],
                r["control"], r["resource"], r["check"], r["detail"],
            ])

    return json_path, csv_path


def annotate_evidence(output_dir: Path, results: list):
    """Inject each category's PASS/FAIL verdicts into its evidence JSON file."""
    grouped = {}
    for r in results:
        grouped.setdefault((r["cloud"], r["category"]), []).append(r)

    for json_file in output_dir.rglob("*.json"):
        if json_file.name in ("MANIFEST.json", "assessment.json"):
            continue
        try:
            pkg = json.loads(json_file.read_text())
        except Exception:
            continue

        category = pkg.get("metadata", {}).get("category")
        cloud = json_file.parent.name.upper()
        rs = grouped.get((cloud, category))
        if rs is None:
            continue

        pkg["assessment"] = {"summary": summarize(rs), "results": rs}
        json_file.write_text(json.dumps(pkg, indent=2, default=str))
