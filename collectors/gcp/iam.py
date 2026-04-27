from collectors.base import BaseCollector

try:
    from google.cloud import iam_admin_v1
    from google.cloud import resourcemanager_v3
    import google.auth
except ImportError:
    pass


class GCPIAMCollector(BaseCollector):
    def __init__(self, project_id: str, credentials=None):
        super().__init__()
        self.project_id = project_id
        self.credentials = credentials
        self.category = "iam"

    def collect(self) -> dict:
        try:
            iam_client = iam_admin_v1.IAMClient(credentials=self.credentials)
            rm_client = resourcemanager_v3.ProjectsClient(credentials=self.credentials)

            # Service accounts
            try:
                parent = f"projects/{self.project_id}"
                service_accounts = list(iam_client.list_service_accounts(name=parent))
                sa_details = []
                for sa in service_accounts:
                    detail = {
                        "name": sa.name,
                        "email": sa.email,
                        "display_name": sa.display_name,
                        "disabled": sa.disabled,
                        "description": sa.description,
                    }
                    # Service account keys
                    try:
                        keys = list(iam_client.list_service_account_keys(name=sa.name))
                        detail["keys"] = [
                            {
                                "name": k.name,
                                "key_type": iam_admin_v1.ServiceAccountKeyType(k.key_type).name,
                                "valid_after_time": str(k.valid_after_time),
                                "valid_before_time": str(k.valid_before_time),
                            }
                            for k in keys
                            if k.key_type == iam_admin_v1.ServiceAccountKeyType.USER_MANAGED
                        ]
                    except Exception:
                        detail["keys"] = []
                    sa_details.append(detail)
                self.results["service_accounts"] = sa_details
            except Exception as e:
                self.errors.append({"action": "service_accounts", "error": str(e)})

            # Project IAM policy
            try:
                project = rm_client.get_project(name=f"projects/{self.project_id}")
                policy = rm_client.get_iam_policy(resource=f"projects/{self.project_id}")
                bindings = []
                for binding in policy.bindings:
                    bindings.append({
                        "role": binding.role,
                        "members": list(binding.members),
                    })
                self.results["iam_policy_bindings"] = bindings
            except Exception as e:
                self.errors.append({"action": "iam_policy", "error": str(e)})

            # Custom roles
            try:
                roles = list(iam_client.list_roles(
                    request=iam_admin_v1.ListRolesRequest(parent=f"projects/{self.project_id}")
                ))
                self.results["custom_roles"] = [
                    {
                        "name": r.name,
                        "title": r.title,
                        "description": r.description,
                        "stage": iam_admin_v1.Role.RoleLaunchStage(r.stage).name,
                        "included_permissions": list(r.included_permissions),
                    }
                    for r in roles
                ]
            except Exception as e:
                self.errors.append({"action": "custom_roles", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_iam_init", "error": str(e)})

        return self.results
