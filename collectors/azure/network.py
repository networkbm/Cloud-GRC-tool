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

            # Virtual networks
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

            # Network security groups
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

            # Public IP addresses
            try:
                pips = list(net_client.public_ip_addresses.list_all())
                self.results["public_ip_addresses"] = [
                    {"name": p.name, "location": p.location,
                     "ip_address": p.ip_address,
                     "allocation_method": p.public_ip_allocation_method}
                    for p in pips
                ]
            except Exception as e:
                self.errors.append({"action": "public_ip_addresses", "error": str(e)})

            # Azure Firewalls
            try:
                firewalls = list(net_client.azure_firewalls.list_all())
                self.results["firewalls"] = [
                    {"name": f.name, "location": f.location,
                     "provisioning_state": f.provisioning_state}
                    for f in firewalls
                ]
            except Exception as e:
                self.errors.append({"action": "firewalls", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_network_init", "error": str(e)})

        return self.results
