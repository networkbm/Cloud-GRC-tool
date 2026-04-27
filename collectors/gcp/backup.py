from collectors.base import BaseCollector

try:
    from google.cloud import compute_v1
    from googleapiclient.discovery import build as google_api_build
except ImportError:
    pass


class GCPBackupCollector(BaseCollector):
    def __init__(self, project_id: str, credentials=None):
        super().__init__()
        self.project_id = project_id
        self.credentials = credentials
        self.category = "backup"

    def collect(self) -> dict:
        try:
            snapshots_client = compute_v1.SnapshotsClient(credentials=self.credentials)
            resource_policies_client = compute_v1.ResourcePoliciesClient(credentials=self.credentials)

            # Persistent disk snapshots
            try:
                snapshots = list(snapshots_client.list(project=self.project_id))
                self.results["disk_snapshots"] = [
                    {
                        "name": s.name,
                        "status": s.status,
                        "disk_size_gb": s.disk_size_gb,
                        "source_disk": s.source_disk,
                        "creation_timestamp": s.creation_timestamp,
                        "storage_bytes": s.storage_bytes,
                    }
                    for s in snapshots
                ]
            except Exception as e:
                self.errors.append({"action": "disk_snapshots", "error": str(e)})

            # Snapshot schedules (resource policies)
            try:
                policies = []
                for region, policy_list in resource_policies_client.aggregated_list(project=self.project_id):
                    for policy in policy_list.resource_policies:
                        if policy.snapshot_schedule_policy:
                            policies.append({
                                "name": policy.name,
                                "region": region,
                                "status": policy.status,
                                "snapshot_schedule": str(policy.snapshot_schedule_policy.schedule),
                                "retention_policy": str(policy.snapshot_schedule_policy.retention_policy),
                            })
                self.results["snapshot_schedules"] = policies
            except Exception as e:
                self.errors.append({"action": "snapshot_schedules", "error": str(e)})

            # Cloud SQL backup configurations
            try:
                sql_service = google_api_build("sqladmin", "v1", credentials=self.credentials)
                response = sql_service.instances().list(project=self.project_id).execute()
                instances = response.get("items", [])
                self.results["cloud_sql_backup_configs"] = [
                    {
                        "name": inst.get("name"),
                        "database_version": inst.get("databaseVersion"),
                        "backup_enabled": inst.get("settings", {}).get("backupConfiguration", {}).get("enabled"),
                        "backup_start_time": inst.get("settings", {}).get("backupConfiguration", {}).get("startTime"),
                        "point_in_time_recovery": inst.get("settings", {}).get("backupConfiguration", {}).get("pointInTimeRecoveryEnabled"),
                        "transaction_log_retention_days": inst.get("settings", {}).get("backupConfiguration", {}).get("transactionLogRetentionDays"),
                    }
                    for inst in instances
                ]
            except Exception as e:
                self.errors.append({"action": "cloud_sql_backup", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_backup_init", "error": str(e)})

        return self.results
