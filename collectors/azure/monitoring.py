from collectors.base import BaseCollector
from collectors.azure.util import enum_val, prop

try:
    from azure.mgmt.monitor import MonitorManagementClient
    from azure.mgmt.security import SecurityCenter
except ImportError:
    pass


class AzureMonitoringCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "monitoring"

    def collect(self) -> dict:
        try:
            monitor_client = MonitorManagementClient(self.credential, self.subscription_id)

            try:
                alerts = list(monitor_client.metric_alerts.list_by_subscription())
                self.results["metric_alerts"] = [
                    {
                        "name": a.name,
                        "location": a.location,
                        "severity": a.severity,
                        "enabled": a.enabled,
                        "scopes": list(a.scopes or []),
                    }
                    for a in alerts
                ]
            except Exception as e:
                self.errors.append({"action": "metric_alerts", "error": str(e)})

            try:
                activity_alerts = list(monitor_client.activity_log_alerts.list_by_subscription_id())
                self.results["activity_log_alerts"] = [
                    {
                        "name": a.name,
                        "location": a.location,
                        "enabled": a.enabled,
                        "scopes": list(a.scopes or []),
                        "operations": _alert_operations(a),
                    }
                    for a in activity_alerts
                ]
            except Exception as e:
                self.errors.append({"action": "activity_log_alerts", "error": str(e)})

            try:
                action_groups = list(monitor_client.action_groups.list_by_subscription_id())
                self.results["action_groups"] = [
                    {
                        "name": ag.name,
                        "location": ag.location,
                        "enabled": ag.enabled,
                        "email_receivers": len(ag.email_receivers or []),
                        "sms_receivers": len(ag.sms_receivers or []),
                        "webhook_receivers": len(ag.webhook_receivers or []),
                    }
                    for ag in action_groups
                ]
            except Exception as e:
                self.errors.append({"action": "action_groups", "error": str(e)})

            try:
                security_client = SecurityCenter(self.credential, self.subscription_id)
                self.results["defender_pricings"] = [
                    {
                        "name": p.name,
                        "pricing_tier": enum_val(
                            prop(p.as_dict() if hasattr(p, "as_dict") else p,
                                 "pricingTier", "pricing_tier")
                            or getattr(p, "pricing_tier", None)
                        ),
                    }
                    for p in _pricing_list(security_client, self.subscription_id)
                ]
            except Exception as e:
                self.errors.append({"action": "defender_pricings", "error": str(e)})

            try:
                security_client = SecurityCenter(self.credential, self.subscription_id)
                self.results["security_auto_provisioning"] = [
                    {
                        "name": s.name,
                        "properties": {
                            "autoProvision": enum_val(
                                prop(s.as_dict() if hasattr(s, "as_dict") else s,
                                     "autoProvision", "auto_provision")
                                or getattr(s, "auto_provision", None)
                            ),
                        },
                    }
                    for s in security_client.auto_provisioning_settings.list()
                ]
            except Exception as e:
                self.errors.append({"action": "auto_provisioning_settings", "error": str(e)})

            try:
                security_client = SecurityCenter(self.credential, self.subscription_id)
                contacts = []
                for c in security_client.security_contacts.list():
                    emails = getattr(c, "emails", None) or getattr(c, "email", None)
                    if isinstance(emails, str):
                        emails = [emails]
                    contacts.append({
                        "name": c.name,
                        "emails": len(emails or []),
                    })
                self.results["security_contacts"] = contacts
            except Exception as e:
                self.errors.append({"action": "security_contacts", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_monitoring_init", "error": str(e)})

        return self.results


def _pricing_list(client, subscription_id):
    attempts = [
        {},
        {"scope_id": "default"},
        {"scope": f"/subscriptions/{subscription_id}"},
    ]
    last_error = None
    for kwargs in attempts:
        try:
            listed = client.pricings.list(**kwargs) if kwargs else client.pricings.list()
            items = getattr(listed, "value", listed)
            return list(items)
        except TypeError as e:
            last_error = e
            continue
    if last_error:
        raise last_error
    return []


def _alert_operations(alert):
    ops = []
    cond = getattr(alert, "condition", None)
    all_of = getattr(cond, "all_of", None) if cond is not None else None
    if all_of is None and isinstance(cond, dict):
        all_of = cond.get("allOf") or cond.get("all_of")
    for clause in all_of or []:
        field = str(getattr(clause, "field", None) or (clause.get("field") if isinstance(clause, dict) else "") or "")
        equals = getattr(clause, "equals", None)
        if equals is None and isinstance(clause, dict):
            equals = clause.get("equals")
        contains = getattr(clause, "contains_any", None)
        if contains is None and isinstance(clause, dict):
            contains = clause.get("containsAny") or clause.get("contains_any")
        if equals:
            ops.append(str(equals))
        for item in contains or []:
            ops.append(str(item))
        if "operation" in field.lower() and not equals and not contains:
            continue
    return ops
