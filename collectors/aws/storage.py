import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSStorageCollector(BaseCollector):
    def __init__(self, session: boto3.Session, collect_global: bool = True):
        super().__init__()
        self.session = session
        self.category = "storage"
        self.collect_global = collect_global

    def collect(self) -> dict:
        s3 = self.session.client("s3")
        ec2 = self.session.client("ec2")
        rds = self.session.client("rds")
        efs = self.session.client("efs")
        dynamodb = self.session.client("dynamodb")
        redshift = self.session.client("redshift")
        elasticache = self.session.client("elasticache")
        fsx = self.session.client("fsx")

        try:
            buckets = s3.list_buckets().get("Buckets", []) if self.collect_global else []
            bucket_details = []

            for bucket in buckets:
                name = bucket["Name"]
                detail = {"Name": name}

                try:
                    enc = s3.get_bucket_encryption(Bucket=name)
                    detail["encryption"] = enc["ServerSideEncryptionConfiguration"]
                except ClientError:
                    detail["encryption"] = None

                try:
                    ver = s3.get_bucket_versioning(Bucket=name)
                    detail["versioning"] = ver.get("Status", "Disabled")
                except ClientError:
                    detail["versioning"] = "Unknown"

                try:
                    pub = s3.get_public_access_block(Bucket=name)
                    detail["public_access_block"] = pub["PublicAccessBlockConfiguration"]
                except ClientError:
                    detail["public_access_block"] = None

                try:
                    log = s3.get_bucket_logging(Bucket=name)
                    detail["logging"] = log.get("LoggingEnabled", None)
                except ClientError:
                    detail["logging"] = None

                try:
                    acl = s3.get_bucket_acl(Bucket=name)
                    detail["acl"] = acl.get("Grants", [])
                except ClientError:
                    detail["acl"] = None

                try:
                    policy = s3.get_bucket_policy(Bucket=name)
                    detail["policy"] = policy.get("Policy")
                except ClientError:
                    detail["policy"] = None

                bucket_details.append(detail)

            self.results["s3_buckets"] = bucket_details
        except ClientError as e:
            self.errors.append({"action": "list_buckets", "error": str(e)})

        try:
            volumes = []
            paginator = ec2.get_paginator("describe_volumes")
            for page in paginator.paginate():
                volumes.extend(page["Volumes"])
            self.results["ebs_volumes"] = volumes
        except ClientError as e:
            self.errors.append({"action": "describe_volumes", "error": str(e)})

        try:
            rds_instances = []
            paginator = rds.get_paginator("describe_db_instances")
            for page in paginator.paginate():
                rds_instances.extend(page["DBInstances"])
            self.results["rds_instances"] = rds_instances
        except ClientError as e:
            self.errors.append({"action": "describe_db_instances", "error": str(e)})

        try:
            snapshots = []
            paginator = rds.get_paginator("describe_db_snapshots")
            for page in paginator.paginate(SnapshotType="manual"):
                snapshots.extend(page["DBSnapshots"])
            self.results["rds_snapshots"] = snapshots
        except ClientError as e:
            self.errors.append({"action": "describe_db_snapshots", "error": str(e)})

        try:
            ebs_snapshots = []
            paginator = ec2.get_paginator("describe_snapshots")
            for page in paginator.paginate(OwnerIds=["self"]):
                ebs_snapshots.extend(page["Snapshots"])
            self.results["ebs_snapshots"] = ebs_snapshots
        except ClientError as e:
            self.errors.append({"action": "describe_snapshots", "error": str(e)})

        try:
            self.results["rds_clusters"] = rds.describe_db_clusters()["DBClusters"]
        except ClientError as e:
            self.errors.append({"action": "describe_db_clusters", "error": str(e)})

        try:
            filesystems = efs.describe_file_systems()["FileSystems"]
            for fs in filesystems:
                try:
                    fs["Policy"] = efs.describe_file_system_policy(
                        FileSystemId=fs["FileSystemId"]).get("Policy")
                except ClientError:
                    fs["Policy"] = None
            self.results["efs_file_systems"] = filesystems
        except ClientError as e:
            self.errors.append({"action": "describe_file_systems", "error": str(e)})

        try:
            tables = []
            paginator = dynamodb.get_paginator("list_tables")
            for page in paginator.paginate():
                for name in page["TableNames"]:
                    tables.append(dynamodb.describe_table(TableName=name)["Table"])
            self.results["dynamodb_tables"] = tables
        except ClientError as e:
            self.errors.append({"action": "describe_dynamodb_tables", "error": str(e)})

        try:
            clusters = redshift.describe_clusters()["Clusters"]
            self.results["redshift_clusters"] = clusters
            self.results["redshift_ssl"] = self._collect_redshift_ssl(redshift, clusters)
        except ClientError as e:
            self.errors.append({"action": "describe_redshift_clusters", "error": str(e)})

        try:
            self.results["fsx_file_systems"] = fsx.describe_file_systems()["FileSystems"]
        except ClientError as e:
            self.errors.append({"action": "describe_fsx_file_systems", "error": str(e)})

        try:
            self.results["elasticache_clusters"] = elasticache.describe_cache_clusters()["CacheClusters"]
        except ClientError as e:
            self.errors.append({"action": "describe_cache_clusters", "error": str(e)})

        return self.results

    def _collect_redshift_ssl(self, redshift, clusters) -> list:
        ssl = []
        for cluster in clusters:
            wanted = {"require_ssl": None, "use_fips_ssl": None}
            for group in cluster.get("ClusterParameterGroups", []):
                name = group.get("ParameterGroupName")
                if not name:
                    continue
                try:
                    params = redshift.describe_cluster_parameters(
                        ParameterGroupName=name)["Parameters"]
                except ClientError:
                    continue
                for param in params:
                    key = param.get("ParameterName")
                    if key in wanted:
                        wanted[key] = param.get("ParameterValue") == "true"
            ssl.append({
                "ClusterIdentifier": cluster.get("ClusterIdentifier"),
                "require_ssl": wanted["require_ssl"],
                "use_fips_ssl": wanted["use_fips_ssl"],
            })
        return ssl
