import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSIAMCollector(BaseCollector):
    def __init__(self, session: boto3.Session):
        super().__init__()
        self.session = session
        self.category = "iam"

    def collect(self) -> dict:
        iam = self.session.client("iam")

        # Users
        try:
            users = []
            paginator = iam.get_paginator("list_users")
            for page in paginator.paginate():
                users.extend(page["Users"])
            self.results["users"] = users
        except ClientError as e:
            self.errors.append({"action": "list_users", "error": str(e)})

        # Credential report
        try:
            iam.generate_credential_report()
            report = iam.get_credential_report()
            self.results["credential_report"] = report["Content"].decode("utf-8")
        except ClientError as e:
            self.errors.append({"action": "credential_report", "error": str(e)})

        # Password policy
        try:
            policy = iam.get_account_password_policy()
            self.results["password_policy"] = policy["PasswordPolicy"]
        except ClientError as e:
            self.errors.append({"action": "password_policy", "error": str(e)})

        # MFA devices
        try:
            mfa_devices = []
            paginator = iam.get_paginator("list_mfa_devices")
            for page in paginator.paginate():
                mfa_devices.extend(page["MFADevices"])
            self.results["mfa_devices"] = mfa_devices
        except ClientError as e:
            self.errors.append({"action": "list_mfa_devices", "error": str(e)})

        # Roles
        try:
            roles = []
            paginator = iam.get_paginator("list_roles")
            for page in paginator.paginate():
                roles.extend(page["Roles"])
            self.results["roles"] = roles
        except ClientError as e:
            self.errors.append({"action": "list_roles", "error": str(e)})

        # Managed policies
        try:
            policies = []
            paginator = iam.get_paginator("list_policies")
            for page in paginator.paginate(Scope="Local"):
                policies.extend(page["Policies"])
            self.results["custom_policies"] = policies
        except ClientError as e:
            self.errors.append({"action": "list_policies", "error": str(e)})

        # Groups
        try:
            groups = []
            paginator = iam.get_paginator("list_groups")
            for page in paginator.paginate():
                groups.extend(page["Groups"])
            self.results["groups"] = groups
        except ClientError as e:
            self.errors.append({"action": "list_groups", "error": str(e)})

        # Account summary
        try:
            summary = iam.get_account_summary()
            self.results["account_summary"] = summary["SummaryMap"]
        except ClientError as e:
            self.errors.append({"action": "account_summary", "error": str(e)})

        # Access keys per user
        try:
            access_keys = []
            for user in self.results.get("users", []):
                keys = iam.list_access_keys(UserName=user["UserName"])
                for key in keys["AccessKeyMetadata"]:
                    access_keys.append(key)
            self.results["access_keys"] = access_keys
        except ClientError as e:
            self.errors.append({"action": "list_access_keys", "error": str(e)})

        return self.results
