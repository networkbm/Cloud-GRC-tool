import json
import urllib.error
import urllib.parse
import urllib.request


GRAPH_ROOT = "https://graph.microsoft.com/v1.0"
ARM_ROOT = "https://management.azure.com"


def enum_val(value):
    if value is None:
        return None
    return str(getattr(value, "value", value))


def resource_group(resource_id):
    parts = (resource_id or "").split("/")
    for i, part in enumerate(parts):
        if part.lower() == "resourcegroups" and i + 1 < len(parts):
            return parts[i + 1]
    return None


def prop(obj, *names):
    if obj is None:
        return None
    if not isinstance(obj, dict):
        for name in names:
            if hasattr(obj, name):
                value = getattr(obj, name)
                if value is not None:
                    return value
        return None
    nested = obj.get("properties") if isinstance(obj.get("properties"), dict) else {}
    for name in names:
        if name in obj and obj[name] is not None:
            return obj[name]
        if name in nested and nested[name] is not None:
            return nested[name]
    return None


def slim_diagnostics(settings):
    out = []
    for d in settings:
        out.append({
            "name": getattr(d, "name", None),
            "has_destination": bool(
                getattr(d, "workspace_id", None)
                or getattr(d, "storage_account_id", None)
                or getattr(d, "event_hub_name", None)
            ),
            "logs_enabled": any(bool(getattr(l, "enabled", False)) for l in (d.logs or [])),
        })
    return out


def list_diagnostics(monitor_client, resource_id):
    try:
        return slim_diagnostics(monitor_client.diagnostic_settings.list(resource_id))
    except Exception:
        return []


def graph_get(credential, path, params=None):
    token = credential.get_token("https://graph.microsoft.com/.default")
    url = GRAPH_ROOT + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    items = []
    while url:
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {token.token}",
            "Accept": "application/json",
        })
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = json.load(resp)
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"Graph {e.code} {path}: {detail}") from e
        if "value" in body:
            items.extend(body["value"])
        elif not items:
            return body
        url = body.get("@odata.nextLink")
        if url and url.startswith("/"):
            url = GRAPH_ROOT + url
    return items


def arm_get(credential, path, api_version):
    token = credential.get_token("https://management.azure.com/.default")
    url = ARM_ROOT + path
    sep = "&" if "?" in url else "?"
    url = f"{url}{sep}api-version={urllib.parse.quote(api_version)}"
    items = []
    while url:
        req = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {token.token}",
            "Accept": "application/json",
        })
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = json.load(resp)
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"ARM {e.code} {path}: {detail}") from e
        if "value" in body:
            items.extend(body["value"])
        elif not items:
            return body
        url = body.get("nextLink")
    return items
