import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSStorageCollector(BaseCollector):
    def __init__(self, session: boto3.Session):
        super().__init__()
        self.session = session
        self.category = "storage"

    def collect(self) -> dict:
        s3 = self.session.client("s3")
        ec2 = self.session.client("ec2")
        rds = self.session.client("rds")

        # S3 buckets
        try:
            buckets_resp = s3.list_buckets()
            buckets = buckets_resp.get("Buckets", [])
            bucket_details = []

            for bucket in buckets:
                name = bucket["Name"]
                detail = {"Name": name}

                # Encryption
                try:
                    enc = s3.get_bucket_encryption(Bucket=name)
                    detail["encryption"] = enc["ServerSideEncryptionConfiguration"]
                except ClientError:
                    detail["encryption"] = None

                # Versioning
                try:
                    ver = s3.get_bucket_versioning(Bucket=name)
                    detail["versioning"] = ver.get("Status", "Disabled")
                except ClientError:
                    detail["versioning"] = "Unknown"

                # Public access block
                try:
                    pub = s3.get_public_access_block(Bucket=name)
                    detail["public_access_block"] = pub["PublicAccessBlockConfiguration"]
                except ClientError:
                    detail["public_access_block"] = None

                # Logging
                try:
                    log = s3.get_bucket_logging(Bucket=name)
                    detail["logging"] = log.get("LoggingEnabled", None)
                except ClientError:
                    detail["logging"] = None

                # ACL
                try:
                    acl = s3.get_bucket_acl(Bucket=name)
                    detail["acl"] = acl.get("Grants", [])
                except ClientError:
                    detail["acl"] = None

                # Bucket policy
                try:
                    policy = s3.get_bucket_policy(Bucket=name)
                    detail["policy"] = policy.get("Policy")
                except ClientError:
                    detail["policy"] = None

                bucket_details.append(detail)

            self.results["s3_buckets"] = bucket_details
        except ClientError as e:
            self.errors.append({"action": "list_buckets", "error": str(e)})

        # EBS volumes
        try:
            volumes = []
            paginator = ec2.get_paginator("describe_volumes")
            for page in paginator.paginate():
                volumes.extend(page["Volumes"])
            self.results["ebs_volumes"] = volumes
        except ClientError as e:
            self.errors.append({"action": "describe_volumes", "error": str(e)})

        # RDS instances
        try:
            rds_instances = []
            paginator = rds.get_paginator("describe_db_instances")
            for page in paginator.paginate():
                rds_instances.extend(page["DBInstances"])
            self.results["rds_instances"] = rds_instances
        except ClientError as e:
            self.errors.append({"action": "describe_db_instances", "error": str(e)})

        # RDS snapshots
        try:
            snapshots = []
            paginator = rds.get_paginator("describe_db_snapshots")
            for page in paginator.paginate(SnapshotType="manual"):
                snapshots.extend(page["DBSnapshots"])
            self.results["rds_snapshots"] = snapshots
        except ClientError as e:
            self.errors.append({"action": "describe_db_snapshots", "error": str(e)})

        return self.results
