from collectors.base import BaseCollector

try:
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.authorization import AuthorizationManagementClient
    from msgraph import GraphServiceClient
except ImportError:
    pass


class AzureIAMCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "iam"

    def collect(self) -> dict:
        try:
            auth_client = AuthorizationManagementClient(self.credential, self.subscription_id)

            try:
                assignments = list(auth_client.role_assignments.list_for_subscription())
                self.results["role_assignments"] = [
                    {
                        "id": a.id,
                        "name": a.name,
                        "role_definition_id": a.role_definition_id,
                        "principal_id": a.principal_id,
                        "principal_type": a.principal_type,
                        "scope": a.scope,
                    }
                    for a in assignments
                ]
            except Exception as e:
                self.errors.append({"action": "role_assignments", "error": str(e)})

            try:
                role_defs = list(auth_client.role_definitions.list(
                    scope=f"/subscriptions/{self.subscription_id}"
                ))
                self.results["role_definitions"] = [
                    {
                        "id": r.id,
                        "name": r.name,
                        "role_name": r.role_name,
                        "description": r.description,
                        "role_type": r.role_type,
                        "permissions": [
                            {
                                "actions": p.actions,
                                "not_actions": p.not_actions,
                                "data_actions": p.data_actions,
                                "not_data_actions": p.not_data_actions,
                            }
                            for p in (r.permissions or [])
                        ],
                    }
                    for r in role_defs
                ]
            except Exception as e:
                self.errors.append({"action": "role_definitions", "error": str(e)})

            try:
                self.results["deny_assignments"] = [
                    d.as_dict() for d in auth_client.deny_assignments.list_for_subscription()
                ]
            except Exception as e:
                self.errors.append({"action": "deny_assignments", "error": str(e)})

            try:
                self.results["classic_administrators"] = [
                    c.as_dict() for c in auth_client.classic_administrators.list()
                ]
            except Exception as e:
                self.errors.append({"action": "classic_administrators", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_iam_init", "error": str(e)})

        return self.results
