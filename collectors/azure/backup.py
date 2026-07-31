from collectors.base import BaseCollector

try:
    from azure.mgmt.recoveryservices import RecoveryServicesClient
    from azure.mgmt.recoveryservicesbackup import RecoveryServicesBackupClient
except ImportError:
    pass


class AzureBackupCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "backup"

    def collect(self) -> dict:
        try:
            rs_client = RecoveryServicesClient(self.credential, self.subscription_id)

            try:
                vaults_out = []
                for v in rs_client.vaults.list_by_subscription_id():
                    rg = v.id.split("/")[4]
                    soft_delete = None
                    try:
                        cfg = rs_client.backup_resource_vault_configs.get(v.name, rg)
                        state = getattr(getattr(cfg, "properties", cfg), "soft_delete_feature_state", None)
                        if state is not None:
                            soft_delete = str(getattr(state, "value", state)).lower() in ("enabled", "alwayson")
                    except Exception:
                        pass
                    vaults_out.append({
                        "name": v.name,
                        "location": v.location,
                        "sku": v.sku.name if v.sku else None,
                        "provisioning_state": v.properties.provisioning_state if v.properties else None,
                        "soft_delete_enabled": soft_delete,
                    })
                self.results["recovery_services_vaults"] = vaults_out
            except Exception as e:
                self.errors.append({"action": "recovery_services_vaults", "error": str(e)})

            try:
                backup_client = RecoveryServicesBackupClient(self.credential, self.subscription_id)
                policies = []
                protected_items = []
                for v in rs_client.vaults.list_by_subscription_id():
                    rg = v.id.split("/")[4]
                    try:
                        for p in backup_client.backup_policies.list(v.name, rg):
                            policies.append(p.as_dict())
                    except Exception:
                        pass
                    try:
                        for i in backup_client.backup_protected_items.list(v.name, rg):
                            protected_items.append(i.as_dict())
                    except Exception:
                        pass
                self.results["backup_policies"] = policies
                self.results["backup_protected_items"] = protected_items
            except Exception as e:
                self.errors.append({"action": "backup_policies", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_backup_init", "error": str(e)})

        return self.results
