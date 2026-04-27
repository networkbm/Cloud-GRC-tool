from collectors.base import BaseCollector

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

            # Activity log profiles
            try:
                profiles = list(monitor_client.log_profiles.list())
                self.results["log_profiles"] = [
                    {
                        "name": p.name,
                        "locations": p.locations,
                        "categories": p.categories,
                        "retention_policy": {
                            "enabled": p.retention_policy.enabled if p.retention_policy else None,
                            "days": p.retention_policy.days if p.retention_policy else None,
                        },
                        "service_bus_rule_id": p.service_bus_rule_id,
                        "storage_account_id": p.storage_account_id,
                    }
                    for p in profiles
                ]
            except Exception as e:
                self.errors.append({"action": "log_profiles", "error": str(e)})

            # Diagnostic settings (subscription level)
            try:
                diag_settings = list(monitor_client.subscription_diagnostic_settings.list())
                self.results["diagnostic_settings"] = [
                    {
                        "name": d.name,
                        "workspace_id": d.workspace_id,
                        "storage_account_id": d.storage_account_id,
                        "event_hub_name": d.event_hub_name,
                        "logs": [
                            {"category": l.category, "enabled": l.enabled}
                            for l in (d.logs or [])
                        ],
                    }
                    for d in diag_settings
                ]
            except Exception as e:
                self.errors.append({"action": "diagnostic_settings", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_logging_init", "error": str(e)})

        return self.results
