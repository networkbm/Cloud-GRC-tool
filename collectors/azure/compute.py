from collectors.base import BaseCollector
from collectors.azure.util import enum_val, prop

try:
    from azure.mgmt.compute import ComputeManagementClient
    from azure.mgmt.containerservice import ContainerServiceClient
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

            try:
                vms = list(compute_client.virtual_machines.list_all())
                self.results["virtual_machines"] = [_vm(v) for v in vms]
            except Exception as e:
                self.errors.append({"action": "virtual_machines", "error": str(e)})

            try:
                vmss = list(compute_client.virtual_machine_scale_sets.list_all())
                self.results["vm_scale_sets"] = [
                    {
                        "name": s.name,
                        "location": s.location,
                        "sku": s.sku.name if s.sku else None,
                        "capacity": s.sku.capacity if s.sku else None,
                        "zones": list(s.zones or []),
                    }
                    for s in vmss
                ]
            except Exception as e:
                self.errors.append({"action": "vm_scale_sets", "error": str(e)})

            try:
                aks_client = ContainerServiceClient(self.credential, self.subscription_id)
                self.results["aks_clusters"] = [_aks(c) for c in aks_client.managed_clusters.list()]
            except Exception as e:
                self.errors.append({"action": "aks_clusters", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_compute_init", "error": str(e)})

        return self.results


def _vm(v):
    sp = getattr(v, "security_profile", None)
    uefi = getattr(sp, "uefi_settings", None) if sp else None
    osp = getattr(v, "os_profile", None)
    linux = getattr(osp, "linux_configuration", None) if osp else None
    windows = getattr(osp, "windows_configuration", None) if osp else None
    patch = None
    if linux and getattr(linux, "patch_settings", None):
        patch = enum_val(linux.patch_settings.patch_mode)
    elif windows and getattr(windows, "patch_settings", None):
        patch = enum_val(windows.patch_settings.patch_mode)
    elif windows:
        patch = "AutomaticByOS" if windows.enable_automatic_updates else "Manual"
    return {
        "name": v.name,
        "id": v.id,
        "location": v.location,
        "vm_size": v.hardware_profile.vm_size if v.hardware_profile else None,
        "os_type": enum_val(
            v.storage_profile.os_disk.os_type
            if v.storage_profile and v.storage_profile.os_disk else None
        ),
        "identity": enum_val(v.identity.type) if v.identity else None,
        "zones": list(v.zones or []),
        "security_type": enum_val(getattr(sp, "security_type", None)) if sp else None,
        "secure_boot": bool(getattr(uefi, "secure_boot_enabled", False)) if uefi else False,
        "vtpm": bool(getattr(uefi, "v_tpm_enabled", False)) if uefi else False,
        "patch_mode": patch,
    }


def _aks(cluster):
    raw = cluster.as_dict() if hasattr(cluster, "as_dict") else {}
    api = prop(raw, "apiServerAccessProfile", "api_server_access_profile") or {}
    net = prop(raw, "networkProfile", "network_profile") or {}
    addons = prop(raw, "addonProfiles", "addon_profiles") or {}
    oidc = prop(raw, "oidcIssuerProfile", "oidc_issuer_profile") or {}
    sec = prop(raw, "securityProfile", "security_profile") or {}
    wi = prop(sec, "workloadIdentity", "workload_identity") or {}
    kms = prop(sec, "azureKeyVaultKms", "azure_key_vault_kms") or {}
    mon = prop(raw, "azureMonitorProfile", "azure_monitor_profile") or {}
    rbac = prop(raw, "enableRbac", "enableRBAC", "enable_rbac")
    if rbac is None:
        rbac = getattr(cluster, "enable_rbac", None)
    return {
        "name": cluster.name,
        "id": getattr(cluster, "id", None),
        "location": cluster.location,
        "enable_rbac": rbac if rbac is not None else True,
        "api_server_access_profile": {
            "enable_private_cluster": prop(api, "enablePrivateCluster", "enable_private_cluster"),
            "authorized_ip_ranges": list(
                prop(api, "authorizedIpRanges", "authorized_ip_ranges") or []
            ),
        },
        "network_profile": {
            "network_policy": prop(net, "networkPolicy", "network_policy"),
            "network_plugin": prop(net, "networkPlugin", "network_plugin"),
        },
        "azure_policy": _addon_enabled(addons, "azurepolicy"),
        "oms_agent": _addon_enabled(addons, "omsagent"),
        "azure_monitor": bool(prop(prop(mon, "metrics") or {}, "enabled")),
        "workload_identity": bool(prop(wi, "enabled")),
        "oidc_issuer": bool(prop(oidc, "enabled")),
        "etcd_kms": bool(prop(kms, "enabled")),
    }


def _addon_enabled(addons, name):
    if not isinstance(addons, dict):
        return False
    for key, value in addons.items():
        if str(key).lower() != name.lower():
            continue
        if isinstance(value, dict):
            return bool(prop(value, "enabled"))
        return bool(getattr(value, "enabled", False))
    return False
