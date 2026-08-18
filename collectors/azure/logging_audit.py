from collectors.base import BaseCollector
from collectors.azure.util import enum_val, prop

try:
    from azure.mgmt.monitor import MonitorManagementClient
except ImportError:
    pass


class AzureLoggingCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "logging"

    def collect(self) -> dict:
        try:
            monitor_client = MonitorManagementClient(self.credential, self.subscription_id)

            try:
                diag_settings = list(monitor_client.subscription_diagnostic_settings.list())
                self.results["diagnostic_settings"] = [
                    {
                        "name": d.name,
                        "workspace_id": d.workspace_id,
                        "storage_account_id": d.storage_account_id,
                        "event_hub_name": d.event_hub_name,
                        "logs": [
                            {
                                "category": l.category,
                                "category_group": getattr(l, "category_group", None),
                                "enabled": bool(l.enabled),
                            }
                            for l in (d.logs or [])
                        ],
                    }
                    for d in diag_settings
                ]
            except Exception as e:
                self.errors.append({"action": "diagnostic_settings", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_logging_init", "error": str(e)})

        try:
            from azure.mgmt.loganalytics import LogAnalyticsManagementClient
            la = LogAnalyticsManagementClient(self.credential, self.subscription_id)
            self.results["log_analytics_workspaces"] = [
                {"name": w.name, "retention_days": _workspace_retention(w)}
                for w in la.workspaces.list()
            ]
        except Exception as e:
            self.errors.append({"action": "log_analytics_workspaces", "error": str(e)})

        try:
            from azure.mgmt.resource.policy import PolicyClient
            policy = PolicyClient(self.credential, self.subscription_id)
            self.results["policy_assignments"] = [
                {
                    "name": a.name,
                    "display_name": a.display_name,
                    "enforcement_mode": enum_val(a.enforcement_mode),
                    "scope": a.scope,
                }
                for a in policy.policy_assignments.list()
            ]
        except Exception as e:
            self.errors.append({"action": "policy_assignments", "error": str(e)})

        try:
            from azure.mgmt.policyinsights import PolicyInsightsClient
            insights = PolicyInsightsClient(self.credential)
            summary = insights.policy_states.summarize_for_subscription(
                "latest", self.subscription_id)
            values = list(getattr(summary, "value", None) or [])
            results = getattr(values[0], "results", None) if values else None
            self.results["policy_compliance"] = {
                "non_compliant": (getattr(results, "non_compliant_resources", 0) or 0) if results else 0,
            }
        except Exception as e:
            self.errors.append({"action": "policy_compliance", "error": str(e)})

        return self.results


def _workspace_retention(workspace):
    days = prop(
        workspace.as_dict() if hasattr(workspace, "as_dict") else workspace,
        "retentionInDays", "retention_in_days",
    )
    if days is None:
        days = getattr(workspace, "retention_in_days", None)
    return days
