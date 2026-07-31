from collectors.base import BaseCollector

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
                    {"name": v.name, "location": v.location,
                     "address_space": v.address_space.address_prefixes if v.address_space else [],
                     "subnets": [s.name for s in (v.subnets or [])]}
                    for v in vnets
                ]
            except Exception as e:
                self.errors.append({"action": "virtual_networks", "error": str(e)})

            try:
                nsgs = list(net_client.network_security_groups.list_all())
                self.results["network_security_groups"] = [
                    {
                        "name": n.name,
                        "location": n.location,
                        "security_rules": [
                            {
                                "name": r.name,
                                "protocol": r.protocol,
                                "source_port_range": r.source_port_range,
                                "destination_port_range": r.destination_port_range,
                                "source_address_prefix": r.source_address_prefix,
                                "destination_address_prefix": r.destination_address_prefix,
                                "access": r.access,
                                "direction": r.direction,
                                "priority": r.priority,
                            }
                            for r in (n.security_rules or [])
                        ],
                    }
                    for n in nsgs
                ]
            except Exception as e:
                self.errors.append({"action": "network_security_groups", "error": str(e)})

            try:
                pips = list(net_client.public_ip_addresses.list_all())
                self.results["public_ip_addresses"] = [
                    {"name": p.name, "location": p.location,
                     "ip_address": p.ip_address,
                     "allocation_method": p.public_ip_allocation_method,
                     "associated": p.ip_configuration is not None}
                    for p in pips
                ]
            except Exception as e:
                self.errors.append({"action": "public_ip_addresses", "error": str(e)})

            try:
                firewalls = list(net_client.azure_firewalls.list_all())
                self.results["firewalls"] = [
                    {"name": f.name, "location": f.location,
                     "provisioning_state": f.provisioning_state}
                    for f in firewalls
                ]
            except Exception as e:
                self.errors.append({"action": "firewalls", "error": str(e)})

            try:
                self.results["load_balancers"] = [
                    lb.as_dict() for lb in net_client.load_balancers.list_all()
                ]
            except Exception as e:
                self.errors.append({"action": "load_balancers", "error": str(e)})

            try:
                self.results["application_gateways"] = [
                    ag.as_dict() for ag in net_client.application_gateways.list_all()
                ]
            except Exception as e:
                self.errors.append({"action": "application_gateways", "error": str(e)})

            try:
                self.results["virtual_network_gateways"] = [
                    gw.as_dict() for gw in net_client.virtual_network_gateways.list_all()
                ]
            except Exception as e:
                self.errors.append({"action": "virtual_network_gateways", "error": str(e)})

            try:
                self.results["route_tables"] = [
                    rt.as_dict() for rt in net_client.route_tables.list_all()
                ]
            except Exception as e:
                self.errors.append({"action": "route_tables", "error": str(e)})

            try:
                self.results["private_endpoints"] = [
                    pe.as_dict() for pe in net_client.private_endpoints.list_by_subscription()
                ]
            except Exception as e:
                self.errors.append({"action": "private_endpoints", "error": str(e)})

            try:
                self.results["ddos_protection_plans"] = [
                    p.as_dict() for p in net_client.ddos_protection_plans.list()
                ]
            except Exception as e:
                self.errors.append({"action": "ddos_protection_plans", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_network_init", "error": str(e)})

        return self.results
