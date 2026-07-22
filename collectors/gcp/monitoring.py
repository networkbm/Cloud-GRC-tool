from collectors.base import BaseCollector

try:
    from google.cloud import monitoring_v3
    from google.cloud import securitycenter_v1
except ImportError:
    pass


class GCPMonitoringCollector(BaseCollector):
    def __init__(self, project_id: str, credentials=None):
        super().__init__()
        self.project_id = project_id
        self.credentials = credentials
        self.category = "monitoring"

    def collect(self) -> dict:
        try:
            monitoring_client = monitoring_v3.AlertPolicyServiceClient(credentials=self.credentials)
            notification_client = monitoring_v3.NotificationChannelServiceClient(credentials=self.credentials)
            scc_client = securitycenter_v1.SecurityCenterClient(credentials=self.credentials)

            name = f"projects/{self.project_id}"

            try:
                policies = list(monitoring_client.list_alert_policies(name=name))
                self.results["alert_policies"] = [
                    {
                        "name": p.name,
                        "display_name": p.display_name,
                        "enabled": p.enabled.value if hasattr(p.enabled, "value") else p.enabled,
                        "conditions": [
                            {"display_name": c.display_name}
                            for c in p.conditions
                        ],
                        "notification_channels": list(p.notification_channels),
                    }
                    for p in policies
                ]
            except Exception as e:
                self.errors.append({"action": "alert_policies", "error": str(e)})

            try:
                channels = list(notification_client.list_notification_channels(name=name))
                self.results["notification_channels"] = [
                    {
                        "name": c.name,
                        "display_name": c.display_name,
                        "type": c.type_,
                        "enabled": c.enabled.value if hasattr(c.enabled, "value") else c.enabled,
                        "verification_status": monitoring_v3.NotificationChannel.VerificationStatus(
                            c.verification_status).name,
                    }
                    for c in channels
                ]
            except Exception as e:
                self.errors.append({"action": "notification_channels", "error": str(e)})

            try:
                org_name = f"projects/{self.project_id}"
                findings = []
                request = securitycenter_v1.ListFindingsRequest(
                    parent=f"projects/{self.project_id}/sources/-",
                    filter='state="ACTIVE"',
                    page_size=100,
                )
                for finding in scc_client.list_findings(request=request):
                    f = finding.finding
                    findings.append({
                        "name": f.name,
                        "category": f.category,
                        "severity": securitycenter_v1.Finding.Severity(f.severity).name,
                        "state": securitycenter_v1.Finding.State(f.state).name,
                        "resource_name": f.resource_name,
                        "description": f.description,
                    })
                    if len(findings) >= 100:
                        break
                self.results["scc_findings"] = findings
            except Exception as e:
                self.errors.append({"action": "scc_findings", "error": str(e)})

            try:
                uptime_client = monitoring_v3.UptimeCheckServiceClient(credentials=self.credentials)
                checks = list(uptime_client.list_uptime_check_configs(parent=name))
                self.results["uptime_checks"] = [
                    {"name": c.name, "display_name": c.display_name}
                    for c in checks
                ]
            except Exception as e:
                self.errors.append({"action": "uptime_checks", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_monitoring_init", "error": str(e)})

        return self.results
