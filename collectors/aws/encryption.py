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
        acm = self.session.client("acm")
        secretsmanager = self.session.client("secretsmanager")
        ssm = self.session.client("ssm")

        try:
            keys = []
            paginator = kms.get_paginator("list_keys")
            for page in paginator.paginate():
                for key_ref in page["Keys"]:
                    key_id = key_ref["KeyId"]
                    detail = {"KeyId": key_id, "KeyArn": key_ref["KeyArn"]}

                    try:
                        meta = kms.describe_key(KeyId=key_id)
                        detail["metadata"] = meta["KeyMetadata"]
                    except ClientError:
                        detail["metadata"] = None

                    try:
                        rotation = kms.get_key_rotation_status(KeyId=key_id)
                        detail["rotation_enabled"] = rotation["KeyRotationEnabled"]
                    except ClientError:
                        detail["rotation_enabled"] = None

                    try:
                        policy = kms.get_key_policy(KeyId=key_id, PolicyName="default")
                        detail["policy"] = policy["Policy"]
                    except ClientError:
                        detail["policy"] = None

                    keys.append(detail)

            self.results["kms_keys"] = keys
        except ClientError as e:
            self.errors.append({"action": "list_keys", "error": str(e)})

        try:
            aliases = []
            paginator = kms.get_paginator("list_aliases")
            for page in paginator.paginate():
                aliases.extend(page["Aliases"])
            self.results["kms_aliases"] = aliases
        except ClientError as e:
            self.errors.append({"action": "list_aliases", "error": str(e)})

        try:
            certs = []
            paginator = acm.get_paginator("list_certificates")
            for page in paginator.paginate():
                certs.extend(page["CertificateSummaryList"])
            self.results["acm_certificates"] = certs
        except ClientError as e:
            self.errors.append({"action": "list_certificates", "error": str(e)})

        try:
            secrets = []
            paginator = secretsmanager.get_paginator("list_secrets")
            for page in paginator.paginate():
                secrets.extend(page["SecretList"])
            for s in secrets:
                try:
                    s["ResourcePolicy"] = secretsmanager.get_resource_policy(
                        SecretId=s["ARN"]).get("ResourcePolicy")
                except ClientError:
                    s["ResourcePolicy"] = None
            self.results["secrets"] = secrets
        except ClientError as e:
            self.errors.append({"action": "list_secrets", "error": str(e)})

        try:
            params = []
            paginator = ssm.get_paginator("describe_parameters")
            for page in paginator.paginate():
                params.extend(page["Parameters"])
            self.results["ssm_parameters"] = params
        except ClientError as e:
            self.errors.append({"action": "describe_parameters", "error": str(e)})

        return self.results
