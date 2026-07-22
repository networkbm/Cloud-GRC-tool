from collectors.base import BaseCollector

try:
    from google.cloud import storage
except ImportError:
    pass


class GCPStorageCollector(BaseCollector):
    def __init__(self, project_id: str, credentials=None):
        super().__init__()
        self.project_id = project_id
        self.credentials = credentials
        self.category = "storage"

    def collect(self) -> dict:
        try:
            storage_client = storage.Client(project=self.project_id, credentials=self.credentials)

            try:
                buckets = list(storage_client.list_buckets())
                bucket_details = []
                for bucket in buckets:
                    bucket.reload()
                    detail = {
                        "name": bucket.name,
                        "location": bucket.location,
                        "storage_class": bucket.storage_class,
                        "versioning_enabled": bucket.versioning_enabled,
                        "requester_pays": bucket.requester_pays,
                        "labels": dict(bucket.labels or {}),
                    }

                    try:
                        policy = bucket.get_iam_policy()
                        detail["iam_bindings"] = [
                            {"role": binding, "members": list(policy[binding])}
                            for binding in policy
                        ]
                    except Exception:
                        detail["iam_bindings"] = None

                    try:
                        detail["default_kms_key"] = bucket.default_kms_key_name
                    except Exception:
                        detail["default_kms_key"] = None

                    try:
                        detail["lifecycle_rules"] = [str(r) for r in bucket.lifecycle_rules]
                    except Exception:
                        detail["lifecycle_rules"] = []

                    try:
                        detail["logging"] = {
                            "log_bucket": bucket.get_logging()
                        }
                    except Exception:
                        detail["logging"] = None

                    bucket_details.append(detail)

                self.results["gcs_buckets"] = bucket_details
            except Exception as e:
                self.errors.append({"action": "gcs_buckets", "error": str(e)})

            try:
                from googleapiclient.discovery import build as google_api_build
                sqladmin = google_api_build("sqladmin", "v1beta4", credentials=self.credentials,
                                            cache_discovery=False)
                resp = sqladmin.instances().list(project=self.project_id).execute()
                self.results["cloud_sql_instances"] = resp.get("items", [])
            except Exception as e:
                self.errors.append({"action": "cloud_sql_instances", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_storage_init", "error": str(e)})

        return self.results
