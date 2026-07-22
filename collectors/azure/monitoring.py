from collectors.base import BaseCollector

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
                        "scopes": a.scopes,
                        "evaluation_frequency": str(a.evaluation_frequency),
                        "window_size": str(a.window_size),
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
                        "scopes": a.scopes,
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
                    p.as_dict() for p in security_client.pricings.list().value
                ]
            except Exception as e:
                self.errors.append({"action": "defender_pricings", "error": str(e)})

            try:
                self.results["security_auto_provisioning"] = [
                    s.as_dict() for s in security_client.auto_provisioning_settings.list()
                ]
            except Exception as e:
                self.errors.append({"action": "auto_provisioning_settings", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_monitoring_init", "error": str(e)})

        return self.results
