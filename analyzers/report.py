"""Turns PASS/FAIL/N-A results into summary rollups, assessment.json/csv, and per-file annotations."""

import csv
import json
from pathlib import Path
from datetime import datetime, timezone

from _version import VERSION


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
    return control.split("-")[0].strip().upper()


def _control_sort_key(control: str):
    fam, _, rest = control.partition("-")
    digits = ""
    i = 0
    while i < len(rest) and rest[i].isdigit():
        digits += rest[i]
        i += 1
    enh = 0
    if i < len(rest) and rest[i] == "(":
        end = rest.find(")", i)
        if end > i:
            try:
                enh = int(rest[i + 1:end])
            except ValueError:
                enh = 0
    try:
        num = int(digits) if digits else 0
    except ValueError:
        num = 0
    return (fam.upper(), num, enh, rest.lower())


def _families_for(result: dict) -> set:
    ids = [result.get("control")]
    ids.extend(result.get("controls") or [])
    return {_family(str(c)) for c in ids if c}


def _result_key(result: dict) -> tuple:
    return (
        result.get("cloud"),
        result.get("category"),
        result.get("resource"),
        result.get("check"),
        result.get("control"),
    )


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


def scope_block(scope: dict) -> dict:
    if not scope or scope.get("mode") != "filtered":
        return {"mode": "all", "file": "scope.json", "count": 0, "ids": []}
    return {
        "mode": "filtered",
        "file": scope.get("file") or "scope.json",
        "count": scope.get("count") or 0,
        "ids": list(scope.get("ids") or []),
    }


def write_assessment(output_dir: Path, results: list, scope: dict = None):
    """Write assessment.json and assessment.csv to the evidence directory."""
    report = {
        "tool": "CloudGRC",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": scope_block(scope),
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
                         "control", "controls", "resource", "check", "detail",
                         "rationale", "assessor_note"])
        for r in results:
            writer.writerow([
                r["status"], r.get("severity") or "", r["cloud"], r["category"],
                r["control"], "; ".join(r.get("controls") or [r["control"]]),
                r["resource"], r["check"], r["detail"],
                r.get("rationale") or "", r.get("assessor_note") or "",
            ])

    return json_path, csv_path


def write_control_families(output_dir: Path, results: list, scope: dict = None):
    families = {}
    seen = {}
    for r in results:
        for fam in _families_for(r):
            bucket = families.setdefault(fam, [])
            keys = seen.setdefault(fam, set())
            key = _result_key(r)
            if key in keys:
                continue
            keys.add(key)
            bucket.append(r)

    controls_dir = output_dir / "controls"
    controls_dir.mkdir(parents=True, exist_ok=True)
    written = []
    index = []
    fam_order = list(NIST_FAMILIES.keys())

    def fam_sort(fam):
        return (fam_order.index(fam) if fam in fam_order else len(fam_order), fam)

    generated = datetime.now(timezone.utc).isoformat()
    for fam in sorted(families, key=fam_sort):
        rows = families[fam]
        if not rows:
            continue
        by_ctl = {}
        for r in rows:
            ids = [r.get("control")]
            ids.extend(c for c in (r.get("controls") or []) if _family(str(c)) == fam)
            primary = r.get("control") if _family(str(r.get("control") or "")) == fam else None
            ctl = primary or next((c for c in ids if c), fam)
            by_ctl.setdefault(str(ctl), []).append(r)

        control_blocks = {}
        for ctl in sorted(by_ctl, key=_control_sort_key):
            ctl_rows = by_ctl[ctl]
            control_blocks[ctl] = {
                **_rollup_counts(ctl_rows),
                "results": ctl_rows,
            }

        summary = summarize(rows)
        payload = {
            "tool": "CloudGRC",
            "version": VERSION,
            "generated_at": generated,
            "family": fam,
            "family_name": NIST_FAMILIES.get(fam, "Other"),
            "summary": summary,
            "by_control": control_blocks,
            "findings": sorted(
                [r for r in rows if r["status"] == "FAIL"],
                key=lambda r: (
                    SEV_LEVELS.index(r["severity"]) if r.get("severity") in SEV_LEVELS else 99,
                    _control_sort_key(str(r.get("control") or "")),
                    str(r.get("resource") or ""),
                ),
            ),
            "results": rows,
        }
        json_path = controls_dir / f"{fam}.json"
        with open(json_path, "w") as f:
            json.dump(payload, f, indent=2, default=str)
        csv_path = controls_dir / f"{fam}.csv"
        with open(csv_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["status", "severity", "cloud", "category",
                             "control", "controls", "resource", "check", "detail",
                             "rationale", "assessor_note"])
            for r in rows:
                writer.writerow([
                    r["status"], r.get("severity") or "", r["cloud"], r["category"],
                    r["control"], "; ".join(r.get("controls") or [r["control"]]),
                    r["resource"], r["check"], r["detail"],
                    r.get("rationale") or "", r.get("assessor_note") or "",
                ])
        written.extend([json_path, csv_path])
        index.append({
            "family": fam,
            "family_name": NIST_FAMILIES.get(fam, "Other"),
            "file": f"{fam}.json",
            "csv": f"{fam}.csv",
            **summary,
            "controls": sorted(control_blocks.keys(), key=_control_sort_key),
        })

    index_path = controls_dir / "INDEX.json"
    with open(index_path, "w") as f:
        json.dump({
            "tool": "CloudGRC",
            "version": VERSION,
            "generated_at": generated,
            "scope": scope_block(scope),
            "families": index,
        }, f, indent=2, default=str)
    written.append(index_path)
    return written


def _rollup_counts(rows: list) -> dict:
    passed = sum(1 for r in rows if r["status"] == "PASS")
    failed = sum(1 for r in rows if r["status"] == "FAIL")
    na = sum(1 for r in rows if r["status"] == "N/A")
    evaluated = passed + failed
    return {
        "passed": passed,
        "failed": failed,
        "not_applicable": na,
        "compliance_rate": round(passed / evaluated, 4) if evaluated else None,
    }


def annotate_evidence(output_dir: Path, results: list):
    """Inject each category's PASS/FAIL verdicts into its evidence JSON file."""
    grouped = {}
    for r in results:
        grouped.setdefault((r["cloud"], r["category"]), []).append(r)

    for json_file in output_dir.rglob("*.json"):
        if json_file.name in ("MANIFEST.json", "assessment.json", "INDEX.json"):
            continue
        if json_file.parent.name == "controls":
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
