from collectors.base import BaseCollector
from collectors.azure.util import enum_val, list_diagnostics, resource_group

try:
    from azure.mgmt.cognitiveservices import CognitiveServicesManagementClient
    from azure.mgmt.monitor import MonitorManagementClient
except ImportError:
    pass


class AzureAICollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "ai"

    def collect(self) -> dict:
        try:
            client = CognitiveServicesManagementClient(self.credential, self.subscription_id)
            try:
                monitor_client = MonitorManagementClient(self.credential, self.subscription_id)
            except Exception:
                monitor_client = None

            accounts = []
            for acct in client.accounts.list():
                kind = str(enum_val(acct.kind) or "")
                if kind.lower() not in ("openai", "aiservices"):
                    continue
                rg = resource_group(acct.id)
                props = getattr(acct, "properties", None) or acct
                enc = getattr(props, "encryption", None) or getattr(acct, "encryption", None)
                key_source = enum_val(getattr(enc, "key_source", None)) if enc else None
                rai = []
                if rg:
                    try:
                        lister = getattr(client, "rai_policies", None)
                        if lister:
                            rai = [p.name for p in lister.list(rg, acct.name)]
                    except Exception as e:
                        self.errors.append({"action": f"openai_rai:{acct.name}", "error": str(e)})
                diag = list_diagnostics(monitor_client, acct.id) if monitor_client and acct.id else []
                accounts.append({
                    "name": acct.name,
                    "kind": kind,
                    "public_network_access": enum_val(
                        getattr(props, "public_network_access", None)
                        or getattr(acct, "public_network_access", None)
                    ),
                    "disable_local_auth": getattr(props, "disable_local_auth", None),
                    "encryption_key_source": key_source,
                    "rai_policies": rai,
                    "diagnostic_logging": any(d.get("logs_enabled") and d.get("has_destination") for d in diag),
                })
            self.results["openai_accounts"] = accounts
        except Exception as e:
            self.errors.append({"action": "azure_openai", "error": str(e)})

        return self.results
