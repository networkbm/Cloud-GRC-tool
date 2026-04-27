from collectors.base import BaseCollector

try:
    from google.cloud import compute_v1
except ImportError:
    pass


class GCPNetworkCollector(BaseCollector):
    def __init__(self, project_id: str, credentials=None):
        super().__init__()
        self.project_id = project_id
        self.credentials = credentials
        self.category = "network"

    def collect(self) -> dict:
        try:
            networks_client = compute_v1.NetworksClient(credentials=self.credentials)
            firewalls_client = compute_v1.FirewallsClient(credentials=self.credentials)
            subnets_client = compute_v1.SubnetworksClient(credentials=self.credentials)
            routers_client = compute_v1.RoutersClient(credentials=self.credentials)

            # VPC networks
            try:
                networks = list(networks_client.list(project=self.project_id))
                self.results["vpc_networks"] = [
                    {
                        "name": n.name,
                        "description": n.description,
                        "auto_create_subnetworks": n.auto_create_subnetworks,
                        "routing_config": n.routing_config.routing_mode if n.routing_config else None,
                        "subnetworks": list(n.subnetworks),
                        "peerings": [{"name": p.name, "network": p.network, "state": p.state} for p in (n.peerings or [])],
                    }
                    for n in networks
                ]
            except Exception as e:
                self.errors.append({"action": "vpc_networks", "error": str(e)})

            # Firewall rules
            try:
                firewalls = list(firewalls_client.list(project=self.project_id))
                self.results["firewall_rules"] = [
                    {
                        "name": f.name,
                        "network": f.network,
                        "direction": f.direction,
                        "priority": f.priority,
                        "disabled": f.disabled,
                        "source_ranges": list(f.source_ranges),
                        "destination_ranges": list(f.destination_ranges),
                        "allowed": [{"ip_protocol": a.ip_protocol, "ports": list(a.ports)} for a in (f.allowed or [])],
                        "denied": [{"ip_protocol": d.ip_protocol, "ports": list(d.ports)} for d in (f.denied or [])],
                    }
                    for f in firewalls
                ]
            except Exception as e:
                self.errors.append({"action": "firewall_rules", "error": str(e)})

            # Subnets (aggregated across regions)
            try:
                subnets = []
                for item in subnets_client.aggregated_list(project=self.project_id):
                    region, subnet_list = item
                    for subnet in subnet_list.subnetworks:
                        subnets.append({
                            "name": subnet.name,
                            "region": region,
                            "network": subnet.network,
                            "ip_cidr_range": subnet.ip_cidr_range,
                            "enable_flow_logs": subnet.enable_flow_logs,
                            "private_ip_google_access": subnet.private_ip_google_access,
                        })
                self.results["subnets"] = subnets
            except Exception as e:
                self.errors.append({"action": "subnets", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_network_init", "error": str(e)})

        return self.results
