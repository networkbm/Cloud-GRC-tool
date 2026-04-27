from collectors.base import BaseCollector

try:
    from azure.mgmt.compute import ComputeManagementClient
except ImportError:
    pass


class AzureComputeCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "compute"

    def collect(self) -> dict:
        try:
            compute_client = ComputeManagementClient(self.credential, self.subscription_id)

            # Virtual machines
            try:
                vms = list(compute_client.virtual_machines.list_all())
                self.results["virtual_machines"] = [
                    {
                        "name": v.name,
                        "location": v.location,
                        "vm_size": v.hardware_profile.vm_size if v.hardware_profile else None,
                        "os_type": v.storage_profile.os_disk.os_type if v.storage_profile and v.storage_profile.os_disk else None,
                        "identity": v.identity.type if v.identity else None,
                        "zones": v.zones,
                    }
                    for v in vms
                ]
            except Exception as e:
                self.errors.append({"action": "virtual_machines", "error": str(e)})

            # VM scale sets
            try:
                vmss = list(compute_client.virtual_machine_scale_sets.list_all())
                self.results["vm_scale_sets"] = [
                    {"name": s.name, "location": s.location,
                     "sku": s.sku.name if s.sku else None,
                     "capacity": s.sku.capacity if s.sku else None}
                    for s in vmss
                ]
            except Exception as e:
                self.errors.append({"action": "vm_scale_sets", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_compute_init", "error": str(e)})

        return self.results
