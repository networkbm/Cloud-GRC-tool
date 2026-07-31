from collectors.base import BaseCollector

try:
    from azure.mgmt.storage import StorageManagementClient
    from azure.mgmt.sql import SqlManagementClient
    from azure.mgmt.compute import ComputeManagementClient
except ImportError:
    pass


class AzureStorageCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "storage"

    def collect(self) -> dict:
        try:
            storage_client = StorageManagementClient(self.credential, self.subscription_id)
            compute_client = ComputeManagementClient(self.credential, self.subscription_id)

            try:
                accounts = list(storage_client.storage_accounts.list())
                self.results["storage_accounts"] = [
                    {
                        "name": a.name,
                        "location": a.location,
                        "kind": a.kind,
                        "sku": a.sku.name if a.sku else None,
                        "https_only": a.enable_https_traffic_only,
                        "minimum_tls_version": a.minimum_tls_version,
                        "encryption": {
                            "services": str(a.encryption.services) if a.encryption else None,
                            "key_source": a.encryption.key_source if a.encryption else None,
                            "require_infrastructure_encryption": (
                                a.encryption.require_infrastructure_encryption if a.encryption else None),
                        },
                        "network_rule_set": {
                            "default_action": a.network_rule_set.default_action if a.network_rule_set else None,
                        },
                        "allow_blob_public_access": a.allow_blob_public_access,
                        "allow_shared_key_access": a.allow_shared_key_access,
                    }
                    for a in accounts
                ]
            except Exception as e:
                self.errors.append({"action": "storage_accounts", "error": str(e)})

            try:
                disks = list(compute_client.disks.list())
                self.results["managed_disks"] = [
                    {
                        "name": d.name,
                        "location": d.location,
                        "disk_size_gb": d.disk_size_gb,
                        "encryption_type": d.encryption.type if d.encryption else None,
                        "disk_state": d.disk_state,
                    }
                    for d in disks
                ]
            except Exception as e:
                self.errors.append({"action": "managed_disks", "error": str(e)})

            try:
                sql_client = SqlManagementClient(self.credential, self.subscription_id)
                servers = list(sql_client.servers.list())

                def _state_enabled(value):
                    if value is None:
                        return None
                    return str(getattr(value, "value", value)).lower() == "enabled"

                servers_out = []
                databases_out = []
                for srv in servers:
                    rg = srv.id.split("/")[4]

                    auditing = None
                    try:
                        pol = sql_client.server_blob_auditing_policies.get(rg, srv.name)
                        auditing = _state_enabled(getattr(pol, "state", None))
                    except Exception:
                        pass

                    ad_admin = None
                    try:
                        admins = list(sql_client.server_azure_ad_administrators.list_by_server(rg, srv.name))
                        ad_admin = len(admins) > 0
                    except Exception:
                        pass

                    servers_out.append({
                        "name": srv.name,
                        "resource_group": rg,
                        "public_network_access": srv.public_network_access,
                        "minimal_tls_version": srv.minimal_tls_version,
                        "auditing_enabled": auditing,
                        "ad_admin_configured": ad_admin,
                    })

                    try:
                        for db in sql_client.databases.list_by_server(rg, srv.name):
                            tde = None
                            try:
                                tde_list = list(sql_client.transparent_data_encryptions.list_by_database(
                                    rg, srv.name, db.name))
                                if tde_list:
                                    tde = _state_enabled(getattr(tde_list[0], "state", None))
                            except Exception:
                                pass
                            databases_out.append({
                                "name": db.name, "server": srv.name, "tde_enabled": tde})
                    except Exception:
                        pass

                self.results["sql_servers"] = servers_out
                self.results["sql_databases"] = databases_out
            except Exception as e:
                self.errors.append({"action": "sql_servers", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_storage_init", "error": str(e)})

        return self.results
