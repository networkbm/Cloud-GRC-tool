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

            # Recovery Services vaults
            try:
                vaults = list(rs_client.vaults.list_by_subscription_id())
                self.results["recovery_services_vaults"] = [
                    {
                        "name": v.name,
                        "location": v.location,
                        "sku": v.sku.name if v.sku else None,
                        "provisioning_state": v.properties.provisioning_state if v.properties else None,
                    }
                    for v in vaults
                ]
            except Exception as e:
                self.errors.append({"action": "recovery_services_vaults", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_backup_init", "error": str(e)})

        return self.results
