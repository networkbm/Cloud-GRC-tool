from collectors.base import BaseCollector
from collectors.azure.util import enum_val, list_diagnostics, resource_group

try:
    from azure.mgmt.storage import StorageManagementClient
    from azure.mgmt.sql import SqlManagementClient
    from azure.mgmt.compute import ComputeManagementClient
    from azure.mgmt.monitor import MonitorManagementClient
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
                monitor_client = MonitorManagementClient(self.credential, self.subscription_id)
            except Exception:
                monitor_client = None

            try:
                accounts_out = []
                for a in storage_client.storage_accounts.list():
                    rg = resource_group(a.id)
                    enc = a.encryption
                    nrs = a.network_rule_set
                    versioning = None
                    delete_retention_days = None
                    if rg:
                        try:
                            blob = storage_client.blob_services.get_service_properties(rg, a.name)
                            versioning = bool(getattr(blob, "is_versioning_enabled", None))
                            policy = getattr(blob, "delete_retention_policy", None)
                            if policy is not None:
                                delete_retention_days = (
                                    policy.days if getattr(policy, "enabled", False) else 0
                                )
                        except Exception as e:
                            self.errors.append({
                                "action": f"blob_service_properties:{a.name}",
                                "error": str(e),
                            })
                    diag = list_diagnostics(monitor_client, a.id) if monitor_client and a.id else []
                    accounts_out.append({
                        "name": a.name,
                        "id": a.id,
                        "resource_group": rg,
                        "location": a.location,
                        "kind": enum_val(a.kind),
                        "sku": a.sku.name if a.sku else None,
                        "https_only": a.enable_https_traffic_only,
                        "minimum_tls_version": enum_val(a.minimum_tls_version),
                        "encryption": {
                            "key_source": enum_val(enc.key_source) if enc else None,
                            "require_infrastructure_encryption": (
                                enc.require_infrastructure_encryption if enc else None
                            ),
                        },
                        "network_rule_set": {
                            "default_action": enum_val(nrs.default_action) if nrs else None,
                        },
                        "allow_blob_public_access": a.allow_blob_public_access,
                        "allow_shared_key_access": a.allow_shared_key_access,
                        "versioning_enabled": versioning,
                        "delete_retention_days": delete_retention_days,
                        "diagnostic_logging": any(d.get("logs_enabled") and d.get("has_destination") for d in diag),
                    })
                self.results["storage_accounts"] = accounts_out
            except Exception as e:
                self.errors.append({"action": "storage_accounts", "error": str(e)})

            try:
                disks = list(compute_client.disks.list())
                self.results["managed_disks"] = [
                    {
                        "name": d.name,
                        "location": d.location,
                        "disk_size_gb": d.disk_size_gb,
                        "encryption_type": enum_val(d.encryption.type) if d.encryption else None,
                        "disk_state": enum_val(d.disk_state),
                    }
                    for d in disks
                ]
            except Exception as e:
                self.errors.append({"action": "managed_disks", "error": str(e)})

            self._collect_sql()
            self._collect_flexible_servers()

        except Exception as e:
            self.errors.append({"action": "azure_storage_init", "error": str(e)})

        return self.results

    def _collect_sql(self):
        try:
            sql_client = SqlManagementClient(self.credential, self.subscription_id)
            servers = list(sql_client.servers.list())
            servers_out = []
            databases_out = []
            for srv in servers:
                rg = resource_group(srv.id)
                auditing = None
                ad_admin = None
                ad_only = None
                firewall_allow_all = None
                if rg:
                    try:
                        pol = sql_client.server_blob_auditing_policies.get(rg, srv.name)
                        auditing = enum_val(getattr(pol, "state", None))
                        auditing = str(auditing).lower() == "enabled" if auditing else None
                    except Exception as e:
                        self.errors.append({"action": f"sql_auditing:{srv.name}", "error": str(e)})
                    try:
                        admins = list(sql_client.server_azure_ad_administrators.list_by_server(rg, srv.name))
                        ad_admin = len(admins) > 0
                    except Exception as e:
                        self.errors.append({"action": f"sql_ad_admin:{srv.name}", "error": str(e)})
                    try:
                        only = sql_client.server_azure_ad_only_authentications.get(rg, srv.name, "Default")
                        ad_only = bool(getattr(only, "azure_ad_only_authentication", False))
                    except Exception as e:
                        self.errors.append({"action": f"sql_ad_only:{srv.name}", "error": str(e)})
                    try:
                        firewall_allow_all = False
                        for fr in sql_client.firewall_rules.list_by_server(rg, srv.name):
                            start = str(fr.start_ip_address or "")
                            end = str(fr.end_ip_address or "")
                            if start == "0.0.0.0" and end == "255.255.255.255":
                                firewall_allow_all = True
                    except Exception as e:
                        self.errors.append({"action": f"sql_firewall:{srv.name}", "error": str(e)})
                        firewall_allow_all = None
                    try:
                        for db in sql_client.databases.list_by_server(rg, srv.name):
                            if db.name == "master":
                                continue
                            tde = None
                            pitr_days = None
                            try:
                                tde_list = list(sql_client.transparent_data_encryptions.list_by_database(
                                    rg, srv.name, db.name))
                                if tde_list:
                                    tde = str(enum_val(getattr(tde_list[0], "state", None))).lower() == "enabled"
                            except Exception as e:
                                self.errors.append({
                                    "action": f"sql_tde:{srv.name}/{db.name}",
                                    "error": str(e),
                                })
                            try:
                                ret = sql_client.backup_short_term_retention_policies.get(
                                    rg, srv.name, db.name, "default")
                                pitr_days = getattr(ret, "retention_days", None)
                            except Exception as e:
                                self.errors.append({
                                    "action": f"sql_pitr:{srv.name}/{db.name}",
                                    "error": str(e),
                                })
                            databases_out.append({
                                "name": db.name, "server": srv.name,
                                "tde_enabled": tde, "pitr_days": pitr_days,
                            })
                    except Exception as e:
                        self.errors.append({"action": f"sql_databases:{srv.name}", "error": str(e)})

                servers_out.append({
                    "name": srv.name,
                    "id": srv.id,
                    "resource_group": rg,
                    "public_network_access": enum_val(srv.public_network_access),
                    "minimal_tls_version": enum_val(srv.minimal_tls_version),
                    "auditing_enabled": auditing,
                    "ad_admin_configured": ad_admin,
                    "ad_only_auth": ad_only,
                    "firewall_allow_all": firewall_allow_all,
                })

            self.results["sql_servers"] = servers_out
            self.results["sql_databases"] = databases_out
        except Exception as e:
            self.errors.append({"action": "sql_servers", "error": str(e)})

    def _collect_flexible_servers(self):
        try:
            from azure.mgmt.rdbms.postgresql_flexibleservers import PostgreSQLManagementClient
            client = PostgreSQLManagementClient(self.credential, self.subscription_id)
            self.results["postgres_flexible_servers"] = [
                {
                    "name": s.name,
                    "id": s.id,
                    "public_network_access": _flex_public(s),
                }
                for s in client.servers.list()
            ]
        except Exception as e:
            self.errors.append({"action": "postgres_flexible_servers", "error": str(e)})

        try:
            from azure.mgmt.rdbms.mysql_flexibleservers import MySQLManagementClient
            client = MySQLManagementClient(self.credential, self.subscription_id)
            self.results["mysql_flexible_servers"] = [
                {
                    "name": s.name,
                    "id": s.id,
                    "public_network_access": _flex_public(s),
                }
                for s in client.servers.list()
            ]
        except Exception as e:
            self.errors.append({"action": "mysql_flexible_servers", "error": str(e)})


def _flex_public(server):
    net = getattr(server, "network", None)
    return enum_val(
        getattr(net, "public_network_access", None)
        if net is not None else None
    ) or enum_val(getattr(server, "public_network_access", None))
