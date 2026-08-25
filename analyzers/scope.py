import json
import re
from pathlib import Path


class ScopeError(Exception):
    pass


_CONTROL = re.compile(
    r"^([A-Za-z]{2})-0*([0-9]+)(?:\(([0-9]+)\))?([A-Za-z])?$"
)


def _parse(raw: str):
    text = str(raw or "").strip()
    if not text:
        return None
    match = _CONTROL.match(text)
    if not match:
        return False
    fam = match.group(1).upper()
    num = int(match.group(2))
    enh = int(match.group(3)) if match.group(3) is not None else None
    letter = (match.group(4) or "").upper()
    return (fam, num, enh, letter)


def _format(parsed) -> str:
    fam, num, enh, letter = parsed
    out = f"{fam}-{num}"
    if enh is not None:
        out += f"({enh})"
    if letter:
        out += letter.lower()
    return out


def _ids_for_result(result: dict) -> list:
    ids = [result.get("control")]
    ids.extend(result.get("controls") or [])
    parsed = []
    for raw in ids:
        item = _parse(raw)
        if item:
            parsed.append(item)
    return parsed


def result_in_scope(result: dict, scope_ids: set) -> bool:
    if not scope_ids:
        return True
    for item in _ids_for_result(result):
        if item in scope_ids:
            return True
        fam, num, _enh, _letter = item
        if (fam, num, None, "") in scope_ids:
            return True
    return False


def filter_results(results: list, scope: dict) -> list:
    if not scope or scope.get("mode") != "filtered":
        return results
    parsed = set(scope.get("parsed") or [])
    return [r for r in results if result_in_scope(r, parsed)]


def load_scope(path: Path) -> dict:
    meta = {
        "mode": "all",
        "file": path.name,
        "ids": [],
        "parsed": [],
        "count": 0,
    }
    if not path.is_file():
        return meta

    try:
        raw = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise ScopeError(f"scope.json is not valid JSON ({e.msg})") from e
    except OSError as e:
        raise ScopeError(f"Could not read scope.json: {e}") from e

    if isinstance(raw, dict):
        raw = raw.get("controls")
        if raw is None:
            raise ScopeError(
                "scope.json must be a JSON array of control IDs, or "
                '{"controls": [...]}'
            )

    if not isinstance(raw, list):
        raise ScopeError("scope.json must be a JSON array of control IDs")

    if len(raw) == 0:
        return meta

    invalid = []
    seen = set()
    ids = []
    parsed = []
    for item in raw:
        result = _parse(item)
        if result is None:
            continue
        if result is False:
            invalid.append(str(item).strip())
            continue
        if result in seen:
            continue
        seen.add(result)
        parsed.append(result)
        ids.append(_format(result))

    if invalid:
        raise ScopeError(
            "scope.json has invalid control ID(s): " + ", ".join(invalid)
            + " — use IDs like AC-2, IA-5, SC-12, IA-5(1)"
        )
    if not parsed:
        raise ScopeError(
            "scope.json has no valid control IDs — use [] to run all checks"
        )

    meta["mode"] = "filtered"
    meta["ids"] = ids
    meta["parsed"] = parsed
    meta["count"] = len(ids)
    return meta
