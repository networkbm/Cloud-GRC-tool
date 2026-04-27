from collectors.base import BaseCollector

try:
    from google.cloud import compute_v1
    from google.cloud import container_v1
except ImportError:
    pass


class GCPComputeCollector(BaseCollector):
    def __init__(self, project_id: str, credentials=None):
        super().__init__()
        self.project_id = project_id
        self.credentials = credentials
        self.category = "compute"

    def collect(self) -> dict:
        try:
            instances_client = compute_v1.InstancesClient(credentials=self.credentials)
            clusters_client = container_v1.ClusterManagerClient(credentials=self.credentials)

            # GCE instances (aggregated across zones)
            try:
                instances = []
                for zone, instance_list in instances_client.aggregated_list(project=self.project_id):
                    for instance in instance_list.instances:
                        instances.append({
                            "name": instance.name,
                            "zone": zone,
                            "machine_type": instance.machine_type,
                            "status": instance.status,
                            "service_accounts": [
                                {"email": sa.email, "scopes": list(sa.scopes)}
                                for sa in (instance.service_accounts or [])
                            ],
                            "shielded_instance_config": {
                                "enable_secure_boot": instance.shielded_instance_config.enable_secure_boot if instance.shielded_instance_config else None,
                                "enable_vtpm": instance.shielded_instance_config.enable_vtpm if instance.shielded_instance_config else None,
                                "enable_integrity_monitoring": instance.shielded_instance_config.enable_integrity_monitoring if instance.shielded_instance_config else None,
                            },
                            "metadata_items": {
                                item.key: item.value
                                for item in (instance.metadata.items if instance.metadata else [])
                            },
                        })
                self.results["gce_instances"] = instances
            except Exception as e:
                self.errors.append({"action": "gce_instances", "error": str(e)})

            # GKE clusters
            try:
                parent = f"projects/{self.project_id}/locations/-"
                response = clusters_client.list_clusters(parent=parent)
                self.results["gke_clusters"] = [
                    {
                        "name": c.name,
                        "location": c.location,
                        "status": container_v1.Cluster.Status(c.status).name,
                        "kubernetes_version": c.current_master_version,
                        "node_count": c.current_node_count,
                        "network": c.network,
                        "subnetwork": c.subnetwork,
                        "private_cluster_config": {
                            "enable_private_nodes": c.private_cluster_config.enable_private_nodes if c.private_cluster_config else None,
                            "enable_private_endpoint": c.private_cluster_config.enable_private_endpoint if c.private_cluster_config else None,
                        },
                        "workload_identity_config": {
                            "workload_pool": c.workload_identity_config.workload_pool if c.workload_identity_config else None,
                        },
                    }
                    for c in response.clusters
                ]
            except Exception as e:
                self.errors.append({"action": "gke_clusters", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_compute_init", "error": str(e)})

        return self.results
