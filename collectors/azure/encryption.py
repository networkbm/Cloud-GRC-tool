from collectors.base import BaseCollector

try:
    from azure.mgmt.keyvault import KeyVaultManagementClient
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
                vaults = list(kv_client.vaults.list())
                self.results["key_vaults"] = [
                    {
                        "name": v.name,
                        "location": v.location,
                        "vault_uri": v.properties.vault_uri if v.properties else None,
                        "sku": v.properties.sku.name if v.properties and v.properties.sku else None,
                        "enabled_for_disk_encryption": v.properties.enabled_for_disk_encryption if v.properties else None,
                        "enabled_for_deployment": v.properties.enabled_for_deployment if v.properties else None,
                        "soft_delete_enabled": v.properties.enable_soft_delete if v.properties else None,
                        "purge_protection_enabled": v.properties.enable_purge_protection if v.properties else None,
                        "rbac_authorization": v.properties.enable_rbac_authorization if v.properties else None,
                        "network_acls": {
                            "default_action": v.properties.network_acls.default_action if v.properties and v.properties.network_acls else None,
                        },
                    }
                    for v in vaults
                ]
            except Exception as e:
                self.errors.append({"action": "key_vaults", "error": str(e)})

            try:
                self.results["managed_hsms"] = [
                    h.as_dict() for h in kv_client.managed_hsms.list_by_subscription()
                ]
            except Exception as e:
                self.errors.append({"action": "managed_hsms", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_encryption_init", "error": str(e)})

        return self.results
