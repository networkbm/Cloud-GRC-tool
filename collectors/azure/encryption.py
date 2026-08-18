from collectors.base import BaseCollector
from collectors.azure.util import enum_val, list_diagnostics, resource_group

try:
    from azure.mgmt.keyvault import KeyVaultManagementClient
    from azure.mgmt.monitor import MonitorManagementClient
except ImportError:
    pass


class AzureEncryptionCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "encryption"

    def collect(self) -> dict:
        try:
            kv_client = KeyVaultManagementClient(self.credential, self.subscription_id)
            try:
                monitor_client = MonitorManagementClient(self.credential, self.subscription_id)
            except Exception:
                monitor_client = None

            try:
                listed = getattr(kv_client.vaults, "list_by_subscription", kv_client.vaults.list)
                vaults_out = []
                for item in listed():
                    rg = resource_group(item.id)
                    name = item.name
                    vault = item
                    if rg:
                        try:
                            vault = kv_client.vaults.get(rg, name)
                        except Exception as e:
                            self.errors.append({"action": f"key_vault_get:{name}", "error": str(e)})
                            continue
                    props = vault.properties
                    acls = props.network_acls if props else None
                    keys = []
                    if rg and hasattr(kv_client, "keys"):
                        try:
                            for k in kv_client.keys.list(rg, name):
                                rot_enabled = None
                                getter = getattr(kv_client.keys, "get_rotation_policy", None)
                                if getter:
                                    try:
                                        pol = getter(rg, name, k.name)
                                        rot_enabled = bool(
                                            getattr(pol, "lifetime_actions", None)
                                        )
                                    except Exception as e:
                                        err = str(e).lower()
                                        if "notfound" in err or "404" in err:
                                            rot_enabled = False
                                        else:
                                            self.errors.append({
                                                "action": f"key_rotation:{name}/{k.name}",
                                                "error": str(e),
                                            })
                                else:
                                    kprops = getattr(k, "properties", k)
                                    rot_enabled = getattr(kprops, "rotation_policy", None) is not None
                                keys.append({
                                    "name": k.name,
                                    "rotation_enabled": rot_enabled,
                                })
                        except Exception as e:
                            self.errors.append({"action": f"key_vault_keys:{name}", "error": str(e)})
                    diag = list_diagnostics(monitor_client, vault.id) if monitor_client and vault.id else []
                    vaults_out.append({
                        "name": vault.name,
                        "id": vault.id,
                        "location": vault.location,
                        "vault_uri": props.vault_uri if props else None,
                        "sku": enum_val(props.sku.name) if props and props.sku else None,
                        "enabled_for_disk_encryption": props.enabled_for_disk_encryption if props else None,
                        "soft_delete_enabled": props.enable_soft_delete if props else None,
                        "purge_protection_enabled": props.enable_purge_protection if props else None,
                        "rbac_authorization": props.enable_rbac_authorization if props else None,
                        "network_acls": {
                            "default_action": enum_val(acls.default_action) if acls else None,
                        },
                        "keys": keys,
                        "diagnostic_logging": any(d.get("logs_enabled") and d.get("has_destination") for d in diag),
                    })
                self.results["key_vaults"] = vaults_out
            except Exception as e:
                self.errors.append({"action": "key_vaults", "error": str(e)})

            try:
                self.results["managed_hsms"] = [
                    {
                        "name": h.name,
                        "sku": enum_val(getattr(getattr(h, "sku", None), "name", None)),
                        "purge_protection_enabled": (
                            getattr(h.properties, "enable_purge_protection", None) if h.properties else None
                        ),
                    }
                    for h in kv_client.managed_hsms.list_by_subscription()
                ]
            except Exception as e:
                self.errors.append({"action": "managed_hsms", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_encryption_init", "error": str(e)})

        return self.results
