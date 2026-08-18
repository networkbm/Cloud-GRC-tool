from collectors.base import BaseCollector
from collectors.azure.util import enum_val, resource_group

try:
    from azure.mgmt.network import NetworkManagementClient
except ImportError:
    pass


class AzureNetworkCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.category = "network"

    def collect(self) -> dict:
        try:
            net_client = NetworkManagementClient(self.credential, self.subscription_id)

            try:
                vnets = list(net_client.virtual_networks.list_all())
                self.results["virtual_networks"] = [
                    {
                        "name": v.name,
                        "location": v.location,
                        "address_space": list(v.address_space.address_prefixes or []) if v.address_space else [],
                        "subnets": [
                            {
                                "name": s.name,
                                "vnet": v.name,
                                "network_security_group": bool(s.network_security_group),
                            }
                            for s in (v.subnets or [])
                        ],
                    }
                    for v in vnets
                ]
            except Exception as e:
                self.errors.append({"action": "virtual_networks", "error": str(e)})

            try:
                nsgs = list(net_client.network_security_groups.list_all())
                self.results["network_security_groups"] = [
                    {
                        "name": n.name,
                        "id": n.id,
                        "location": n.location,
                        "security_rules": [_nsg_rule(r) for r in (n.security_rules or [])],
                        "default_security_rules": [_nsg_rule(r) for r in (n.default_security_rules or [])],
                    }
                    for n in nsgs
                ]
            except Exception as e:
                self.errors.append({"action": "network_security_groups", "error": str(e)})

            try:
                pips = list(net_client.public_ip_addresses.list_all())
                self.results["public_ip_addresses"] = [
                    {
                        "name": p.name,
                        "location": p.location,
                        "ip_address": p.ip_address,
                        "allocation_method": enum_val(p.public_ip_allocation_method),
                        "associated": p.ip_configuration is not None,
                    }
                    for p in pips
                ]
            except Exception as e:
                self.errors.append({"action": "public_ip_addresses", "error": str(e)})

            try:
                self.results["application_gateways"] = [
                    {
                        "name": ag.name,
                        "location": ag.location,
                        "properties": {
                            "webApplicationFirewallConfiguration": _waf_config(ag),
                            "firewallPolicy": (
                                {"id": ag.firewall_policy.id}
                                if getattr(ag, "firewall_policy", None) and getattr(ag.firewall_policy, "id", None)
                                else None
                            ),
                        },
                    }
                    for ag in net_client.application_gateways.list_all()
                ]
            except Exception as e:
                self.errors.append({"action": "application_gateways", "error": str(e)})

            try:
                self.results["route_tables"] = [
                    {
                        "name": rt.name,
                        "properties": {
                            "routes": [
                                {
                                    "name": route.name,
                                    "properties": {
                                        "addressPrefix": route.address_prefix,
                                        "nextHopType": enum_val(route.next_hop_type),
                                    },
                                }
                                for route in (rt.routes or [])
                            ],
                        },
                    }
                    for rt in net_client.route_tables.list_all()
                ]
            except Exception as e:
                self.errors.append({"action": "route_tables", "error": str(e)})

            try:
                self.results["private_endpoints"] = [
                    {
                        "name": pe.name,
                        "location": pe.location,
                        "targets": [
                            c.private_link_service_id
                            for c in list(pe.private_link_service_connections or [])
                            + list(pe.manual_private_link_service_connections or [])
                            if getattr(c, "private_link_service_id", None)
                        ],
                    }
                    for pe in net_client.private_endpoints.list_by_subscription()
                ]
            except Exception as e:
                self.errors.append({"action": "private_endpoints", "error": str(e)})

            try:
                self.results["ddos_protection_plans"] = [
                    {"name": p.name, "location": p.location}
                    for p in net_client.ddos_protection_plans.list()
                ]
            except Exception as e:
                self.errors.append({"action": "ddos_protection_plans", "error": str(e)})

            try:
                flow_logs = []
                for watcher in net_client.network_watchers.list_all():
                    rg = resource_group(watcher.id)
                    if not rg:
                        continue
                    try:
                        for fl in net_client.flow_logs.list(rg, watcher.name):
                            flow_logs.append({
                                "name": fl.name,
                                "enabled": bool(fl.enabled),
                                "target_resource_id": fl.target_resource_id,
                                "retention_days": (
                                    fl.retention_policy.days if fl.retention_policy else None
                                ),
                            })
                    except Exception as e:
                        self.errors.append({
                            "action": f"flow_logs:{watcher.name}",
                            "error": str(e),
                        })
                self.results["nsg_flow_logs"] = flow_logs
            except Exception as e:
                self.errors.append({"action": "network_watchers", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_network_init", "error": str(e)})

        return self.results


def _nsg_rule(r):
    return {
        "name": r.name,
        "protocol": enum_val(r.protocol),
        "source_port_range": r.source_port_range,
        "destination_port_range": r.destination_port_range,
        "destination_port_ranges": list(r.destination_port_ranges or []),
        "source_address_prefix": r.source_address_prefix,
        "source_address_prefixes": list(r.source_address_prefixes or []),
        "destination_address_prefix": r.destination_address_prefix,
        "access": enum_val(r.access),
        "direction": enum_val(r.direction),
        "priority": r.priority,
    }


def _waf_config(ag):
    cfg = getattr(ag, "web_application_firewall_configuration", None)
    if cfg is None:
        return None
    return {"enabled": bool(getattr(cfg, "enabled", False))}
