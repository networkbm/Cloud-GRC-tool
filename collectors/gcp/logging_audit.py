from collectors.base import BaseCollector

try:
    from google.cloud import logging_v2
except ImportError:
    pass


class GCPLoggingCollector(BaseCollector):
    def __init__(self, project_id: str, credentials=None):
        super().__init__()
        self.project_id = project_id
        self.credentials = credentials
        self.category = "logging"

    def collect(self) -> dict:
        try:
            logging_client = logging_v2.ConfigServiceV2Client(credentials=self.credentials)
            parent = f"projects/{self.project_id}"

            try:
                sinks = list(logging_client.list_sinks(parent=parent))
                self.results["log_sinks"] = [
                    {
                        "name": s.name,
                        "destination": s.destination,
                        "filter": s.filter,
                        "include_children": s.include_children,
                        "disabled": s.disabled,
                    }
                    for s in sinks
                ]
            except Exception as e:
                self.errors.append({"action": "log_sinks", "error": str(e)})

            try:
                buckets = list(logging_client.list_buckets(parent=parent))
                self.results["log_buckets"] = [
                    {
                        "name": b.name,
                        "description": b.description,
                        "retention_days": b.retention_days,
                        "locked": b.locked,
                        "lifecycle_state": logging_v2.LifecycleState(b.lifecycle_state).name,
                    }
                    for b in buckets
                ]
            except Exception as e:
                self.errors.append({"action": "log_buckets", "error": str(e)})

            try:
                exclusions = list(logging_client.list_exclusions(parent=parent))
                self.results["log_exclusions"] = [
                    {
                        "name": e.name,
                        "description": e.description,
                        "filter": e.filter,
                        "disabled": e.disabled,
                    }
                    for e in exclusions
                ]
            except Exception as e:
                self.errors.append({"action": "log_exclusions", "error": str(e)})

            try:
                metrics_client = logging_v2.MetricsServiceV2Client(credentials=self.credentials)
                metrics = list(metrics_client.list_log_metrics(parent=parent))
                self.results["log_metrics"] = [
                    {"name": m.name, "description": m.description, "filter": m.filter}
                    for m in metrics
                ]
            except Exception as e:
                self.errors.append({"action": "log_metrics", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_logging_init", "error": str(e)})

        return self.results
