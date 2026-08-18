from collectors.base import BaseCollector
from collectors.azure.util import enum_val, resource_group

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
                    rg = resource_group(v.id)
                    soft_delete = None
                    if rg:
                        try:
                            cfg = rs_client.backup_resource_vault_configs.get(v.name, rg)
                            state = getattr(getattr(cfg, "properties", cfg), "soft_delete_feature_state", None)
                            if state is not None:
                                soft_delete = str(enum_val(state)).lower() in ("enabled", "alwayson")
                        except Exception as e:
                            self.errors.append({
                                "action": f"backup_vault_config:{v.name}",
                                "error": str(e),
                            })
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
                    rg = resource_group(v.id)
                    if not rg:
                        continue
                    try:
                        for p in backup_client.backup_policies.list(v.name, rg):
                            policies.append({
                                "name": p.name,
                                "backup_management_type": enum_val(
                                    getattr(p, "backup_management_type", None)
                                ),
                            })
                    except Exception as e:
                        self.errors.append({
                            "action": f"backup_policies:{v.name}",
                            "error": str(e),
                        })
                    try:
                        for i in backup_client.backup_protected_items.list(v.name, rg):
                            raw = i.as_dict() if hasattr(i, "as_dict") else {}
                            props = raw.get("properties") if isinstance(raw.get("properties"), dict) else {}
                            protected_items.append({
                                "name": i.name,
                                "protected_item_type": enum_val(
                                    getattr(i, "protected_item_type", None)
                                ) or props.get("protectedItemType") or props.get("backupManagementType"),
                                "source_resource_id": (
                                    getattr(i, "virtual_machine_id", None)
                                    or props.get("virtualMachineId")
                                    or props.get("sourceResourceId")
                                    or props.get("friendlyName")
                                ),
                            })
                    except Exception as e:
                        self.errors.append({
                            "action": f"backup_protected_items:{v.name}",
                            "error": str(e),
                        })
                self.results["backup_policies"] = policies
                self.results["backup_protected_items"] = protected_items
            except Exception as e:
                self.errors.append({"action": "backup_policies", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_backup_init", "error": str(e)})

        return self.results
