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
        accessanalyzer = self.session.client("accessanalyzer")

        try:
            users = []
            paginator = iam.get_paginator("list_users")
            for page in paginator.paginate():
                users.extend(page["Users"])
            self.results["users"] = users
        except ClientError as e:
            self.errors.append({"action": "list_users", "error": str(e)})

        try:
            iam.generate_credential_report()
            report = iam.get_credential_report()
            self.results["credential_report"] = report["Content"].decode("utf-8")
        except ClientError as e:
            self.errors.append({"action": "credential_report", "error": str(e)})

        try:
            policy = iam.get_account_password_policy()
            self.results["password_policy"] = policy["PasswordPolicy"]
        except ClientError as e:
            self.errors.append({"action": "password_policy", "error": str(e)})

        try:
            mfa_devices = []
            paginator = iam.get_paginator("list_mfa_devices")
            for page in paginator.paginate():
                mfa_devices.extend(page["MFADevices"])
            self.results["mfa_devices"] = mfa_devices
        except ClientError as e:
            self.errors.append({"action": "list_mfa_devices", "error": str(e)})

        try:
            roles = []
            paginator = iam.get_paginator("list_roles")
            for page in paginator.paginate():
                roles.extend(page["Roles"])
            self.results["roles"] = roles
        except ClientError as e:
            self.errors.append({"action": "list_roles", "error": str(e)})

        try:
            policies = []
            paginator = iam.get_paginator("list_policies")
            for page in paginator.paginate(Scope="Local"):
                policies.extend(page["Policies"])
            for pol in policies:
                try:
                    version = iam.get_policy_version(
                        PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])
                    pol["PolicyDocument"] = version["PolicyVersion"]["Document"]
                except ClientError:
                    pol["PolicyDocument"] = None
            self.results["custom_policies"] = policies
        except ClientError as e:
            self.errors.append({"action": "list_policies", "error": str(e)})

        try:
            groups = []
            paginator = iam.get_paginator("list_groups")
            for page in paginator.paginate():
                groups.extend(page["Groups"])
            self.results["groups"] = groups
        except ClientError as e:
            self.errors.append({"action": "list_groups", "error": str(e)})

        try:
            summary = iam.get_account_summary()
            self.results["account_summary"] = summary["SummaryMap"]
        except ClientError as e:
            self.errors.append({"action": "account_summary", "error": str(e)})

        try:
            access_keys = []
            for user in self.results.get("users", []):
                keys = iam.list_access_keys(UserName=user["UserName"])
                for key in keys["AccessKeyMetadata"]:
                    access_keys.append(key)
            self.results["access_keys"] = access_keys
        except ClientError as e:
            self.errors.append({"action": "list_access_keys", "error": str(e)})

        try:
            self.results["saml_providers"] = iam.list_saml_providers()["SAMLProviderList"]
        except ClientError as e:
            self.errors.append({"action": "list_saml_providers", "error": str(e)})

        try:
            self.results["oidc_providers"] = iam.list_open_id_connect_providers()["OpenIDConnectProviderList"]
        except ClientError as e:
            self.errors.append({"action": "list_open_id_connect_providers", "error": str(e)})

        try:
            self.results["virtual_mfa_devices"] = iam.list_virtual_mfa_devices()["VirtualMFADevices"]
        except ClientError as e:
            self.errors.append({"action": "list_virtual_mfa_devices", "error": str(e)})

        try:
            profiles = []
            paginator = iam.get_paginator("list_instance_profiles")
            for page in paginator.paginate():
                profiles.extend(page["InstanceProfiles"])
            self.results["instance_profiles"] = profiles
        except ClientError as e:
            self.errors.append({"action": "list_instance_profiles", "error": str(e)})

        try:
            self.results["server_certificates"] = iam.list_server_certificates()["ServerCertificateMetadataList"]
        except ClientError as e:
            self.errors.append({"action": "list_server_certificates", "error": str(e)})

        try:
            self.results["account_aliases"] = iam.list_account_aliases()["AccountAliases"]
        except ClientError as e:
            self.errors.append({"action": "list_account_aliases", "error": str(e)})

        try:
            self.results["access_analyzers"] = accessanalyzer.list_analyzers()["analyzers"]
        except ClientError as e:
            self.errors.append({"action": "list_analyzers", "error": str(e)})

        return self.results
