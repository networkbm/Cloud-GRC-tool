import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSEncryptionCollector(BaseCollector):
    def __init__(self, session: boto3.Session):
        super().__init__()
        self.session = session
        self.category = "encryption"

    def collect(self) -> dict:
        kms = self.session.client("kms")

        # KMS keys
        try:
            keys = []
            paginator = kms.get_paginator("list_keys")
            for page in paginator.paginate():
                for key_ref in page["Keys"]:
                    key_id = key_ref["KeyId"]
                    detail = {"KeyId": key_id, "KeyArn": key_ref["KeyArn"]}

                    # Key metadata
                    try:
                        meta = kms.describe_key(KeyId=key_id)
                        detail["metadata"] = meta["KeyMetadata"]
                    except ClientError:
                        detail["metadata"] = None

                    # Rotation status
                    try:
                        rotation = kms.get_key_rotation_status(KeyId=key_id)
                        detail["rotation_enabled"] = rotation["KeyRotationEnabled"]
                    except ClientError:
                        detail["rotation_enabled"] = None

                    # Key policy
                    try:
                        policy = kms.get_key_policy(KeyId=key_id, PolicyName="default")
                        detail["policy"] = policy["Policy"]
                    except ClientError:
                        detail["policy"] = None

                    keys.append(detail)

            self.results["kms_keys"] = keys
        except ClientError as e:
            self.errors.append({"action": "list_keys", "error": str(e)})

        # Key aliases
        try:
            aliases = []
            paginator = kms.get_paginator("list_aliases")
            for page in paginator.paginate():
                aliases.extend(page["Aliases"])
            self.results["kms_aliases"] = aliases
        except ClientError as e:
            self.errors.append({"action": "list_aliases", "error": str(e)})

        return self.results
