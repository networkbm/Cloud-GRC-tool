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
                        "network_policy": {
                            "enabled": c.network_policy.enabled if c.network_policy else None,
                        },
                        "legacy_abac": {
                            "enabled": c.legacy_abac.enabled if c.legacy_abac else None,
                        },
                        "master_authorized_networks_config": {
                            "enabled": c.master_authorized_networks_config.enabled if c.master_authorized_networks_config else None,
                        },
                        "release_channel": (
                            container_v1.ReleaseChannel.Channel(c.release_channel.channel).name
                            if c.release_channel else None
                        ),
                        "database_encryption": (
                            container_v1.DatabaseEncryption.State(c.database_encryption.state).name
                            if c.database_encryption else None
                        ),
                    }
                    for c in response.clusters
                ]
            except Exception as e:
                self.errors.append({"action": "gke_clusters", "error": str(e)})

            try:
                disks_client = compute_v1.DisksClient(credentials=self.credentials)
                disks = []
                for zone, scoped in disks_client.aggregated_list(project=self.project_id):
                    for d in scoped.disks:
                        disks.append({
                            "name": d.name, "zone": zone, "size_gb": d.size_gb, "status": d.status,
                            "kms_key": d.disk_encryption_key.kms_key_name if d.disk_encryption_key else None,
                        })
                self.results["compute_disks"] = disks
            except Exception as e:
                self.errors.append({"action": "compute_disks", "error": str(e)})

            try:
                images_client = compute_v1.ImagesClient(credentials=self.credentials)
                self.results["compute_images"] = [
                    {"name": i.name, "status": i.status, "family": i.family}
                    for i in images_client.list(project=self.project_id)
                ]
            except Exception as e:
                self.errors.append({"action": "compute_images", "error": str(e)})

            try:
                tmpl_client = compute_v1.InstanceTemplatesClient(credentials=self.credentials)
                self.results["instance_templates"] = [
                    {"name": t.name, "description": t.description}
                    for t in tmpl_client.list(project=self.project_id)
                ]
            except Exception as e:
                self.errors.append({"action": "instance_templates", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_compute_init", "error": str(e)})

        return self.results
