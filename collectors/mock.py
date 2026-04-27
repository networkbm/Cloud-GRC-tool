"""
Mock collectors for demo mode — generates realistic fake data
so the full TUI flow can be tested without cloud credentials.
"""

import random
from collectors.base import BaseCollector


def _fake_arn(service, resource):
    account = "123456789012"
    region = "us-east-1"
    return f"arn:aws:{service}:{region}:{account}:{resource}"


class MockCollector(BaseCollector):
    def __init__(self, cloud: str, category: str, simulate_error: bool = False):
        super().__init__()
        self.cloud = cloud
        self.category = category
        self.simulate_error = simulate_error

    def collect(self) -> dict:
        import time
        time.sleep(random.uniform(0.3, 1.2))  # simulate API latency

        if self.simulate_error:
            self.errors.append({"action": "mock_action", "error": "Simulated permission denied"})

        generators = {
            "iam": self._mock_iam,
            "network": self._mock_network,
            "storage": self._mock_storage,
            "compute": self._mock_compute,
            "logging": self._mock_logging,
            "encryption": self._mock_encryption,
            "monitoring": self._mock_monitoring,
            "vulnerability": self._mock_vulnerability,
            "backup": self._mock_backup,
        }

        fn = generators.get(self.category)
        if fn:
            fn()

        return self.results

    def _mock_iam(self):
        users = [
            {"UserName": f"svc-{svc}", "UserId": f"AIDA{i:016X}",
             "Arn": _fake_arn("iam", f"user/svc-{svc}"),
             "MFAEnabled": random.choice([True, False]),
             "PasswordLastUsed": "2026-04-01T12:00:00Z"}
            for i, svc in enumerate(["deploy", "monitoring", "backup", "readonly", "scanner"])
        ]
        users += [
            {"UserName": "bruce.wayne", "UserId": "AIDA0000000000000001",
             "Arn": _fake_arn("iam", "user/bruce.wayne"),
             "MFAEnabled": True, "PasswordLastUsed": "2026-04-22T09:15:00Z"},
        ]
        self.results["users"] = users
        self.results["password_policy"] = {
            "MinimumPasswordLength": 14,
            "RequireSymbols": True,
            "RequireNumbers": True,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
            "MaxPasswordAge": 90,
            "PasswordReusePrevention": 24,
        }
        self.results["mfa_devices"] = [
            {"UserName": u["UserName"], "SerialNumber": f"arn:aws:iam::123456789012:mfa/{u['UserName']}",
             "EnableDate": "2025-01-01T00:00:00Z"}
            for u in users if u["MFAEnabled"]
        ]
        self.results["roles"] = [
            {"RoleName": f"role-{r}", "RoleId": f"AROA{i:016X}",
             "Arn": _fake_arn("iam", f"role/role-{r}"),
             "CreateDate": "2024-06-01T00:00:00Z"}
            for i, r in enumerate(["ec2-ssm", "lambda-exec", "ecs-task", "codebuild", "readonly"])
        ]
        self.results["access_keys"] = [
            {"UserName": "svc-deploy", "AccessKeyId": "AKIA0000000000000001",
             "Status": "Active", "CreateDate": "2025-10-01T00:00:00Z"},
            {"UserName": "svc-monitoring", "AccessKeyId": "AKIA0000000000000002",
             "Status": "Active", "CreateDate": "2026-01-15T00:00:00Z"},
        ]

    def _mock_network(self):
        self.results["vpcs"] = [
            {"VpcId": "vpc-0a1b2c3d4e5f60001", "CidrBlock": "10.0.0.0/16",
             "IsDefault": False, "State": "available",
             "Tags": [{"Key": "Name", "Value": "prod-vpc"}]},
            {"VpcId": "vpc-0a1b2c3d4e5f60002", "CidrBlock": "172.16.0.0/16",
             "IsDefault": False, "State": "available",
             "Tags": [{"Key": "Name", "Value": "staging-vpc"}]},
        ]
        self.results["security_groups"] = [
            {"GroupId": f"sg-{i:010x}", "GroupName": name, "Description": desc,
             "IpPermissions": perms}
            for i, (name, desc, perms) in enumerate([
                ("sg-web", "Web tier", [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                          "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]),
                ("sg-app", "App tier", [{"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080,
                                          "IpRanges": [{"CidrIp": "10.0.0.0/16"}]}]),
                ("sg-db", "DB tier", [{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
                                        "IpRanges": [{"CidrIp": "172.16.0.0/16"}]}]),
            ])
        ]
        self.results["flow_logs"] = [
            {"FlowLogId": "fl-00000001", "FlowLogStatus": "ACTIVE",
             "ResourceId": "vpc-0a1b2c3d4e5f60001",
             "TrafficType": "ALL", "LogDestinationType": "cloud-watch-logs"}
        ]
        self.results["subnets"] = [
            {"SubnetId": f"subnet-{i:08x}", "CidrBlock": f"10.0.{i}.0/24",
             "AvailabilityZone": f"us-east-1{'abc'[i%3]}",
             "MapPublicIpOnLaunch": i < 2}
            for i in range(6)
        ]

    def _mock_storage(self):
        self.results["s3_buckets"] = [
            {"Name": name, "encryption": enc, "versioning": ver,
             "public_access_block": {"BlockPublicAcls": True, "BlockPublicPolicy": True,
                                      "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
             "logging": log}
            for name, enc, ver, log in [
                ("prod-app-assets", {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}, "Enabled", {"TargetBucket": "prod-access-logs"}),
                ("prod-backups", {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}, "Enabled", None),
                ("staging-uploads", {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}, "Suspended", None),
                ("audit-logs", {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}, "Enabled", None),
            ]
        ]
        self.results["rds_instances"] = [
            {"DBInstanceIdentifier": "prod-postgres", "DBInstanceClass": "db.r6g.large",
             "Engine": "postgres", "EngineVersion": "15.4",
             "StorageEncrypted": True, "MultiAZ": True,
             "BackupRetentionPeriod": 35, "DeletionProtection": True},
        ]
        self.results["ebs_volumes"] = [
            {"VolumeId": f"vol-{i:010x}", "Size": size, "Encrypted": enc,
             "State": "in-use", "VolumeType": "gp3"}
            for i, (size, enc) in enumerate([(100, True), (500, True), (200, False), (50, True)])
        ]

    def _mock_compute(self):
        self.results["ec2_instances"] = [
            {"InstanceId": f"i-{i:017x}", "InstanceType": itype,
             "State": {"Name": "running"}, "Platform": "linux",
             "IamInstanceProfile": {"Arn": _fake_arn("iam", f"instance-profile/role-ec2-ssm")},
             "Tags": [{"Key": "Name", "Value": name}]}
            for i, (name, itype) in enumerate([
                ("prod-web-01", "t3.medium"), ("prod-web-02", "t3.medium"),
                ("prod-app-01", "m5.large"), ("prod-app-02", "m5.large"),
                ("bastion", "t3.micro"),
            ])
        ]
        self.results["load_balancers"] = [
            {"LoadBalancerArn": _fake_arn("elasticloadbalancing", "loadbalancer/app/prod-alb/abc123"),
             "DNSName": "prod-alb-123456.us-east-1.elb.amazonaws.com",
             "Type": "application", "Scheme": "internet-facing",
             "State": {"Code": "active"}}
        ]

    def _mock_logging(self):
        self.results["cloudtrail_trails"] = [
            {"Name": "prod-trail", "S3BucketName": "audit-logs",
             "IsMultiRegionTrail": True, "LogFileValidationEnabled": True,
             "HasCustomEventSelectors": True,
             "status": {"IsLogging": True, "LatestDeliveryTime": "2026-04-23T06:00:00Z"},
             "event_selectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}
        ]
        self.results["cloudwatch_log_groups"] = [
            {"logGroupName": name, "retentionInDays": ret,
             "storedBytes": random.randint(1000000, 999999999)}
            for name, ret in [
                ("/aws/cloudtrail/prod", 365), ("/aws/lambda/api-handler", 90),
                ("/aws/rds/prod-postgres", 30), ("application/prod", 180),
            ]
        ]
        self.results["config_recorders"] = [
            {"name": "default", "roleARN": _fake_arn("iam", "role/aws-config-role"),
             "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": True}}
        ]
        self.results["config_recorder_status"] = [
            {"name": "default", "recording": True, "lastStatus": "SUCCESS",
             "lastStartTime": "2026-04-23T00:00:00Z"}
        ]

    def _mock_encryption(self):
        self.results["kms_keys"] = [
            {"KeyId": f"mrk-{i:032x}",
             "KeyArn": _fake_arn("kms", f"key/mrk-{i:032x}"),
             "metadata": {"KeyState": "Enabled", "KeyUsage": "ENCRYPT_DECRYPT",
                           "KeyManager": mgr, "Description": desc},
             "rotation_enabled": rot}
            for i, (desc, mgr, rot) in enumerate([
                ("RDS encryption key", "CUSTOMER", True),
                ("S3 data key", "CUSTOMER", True),
                ("EBS volumes key", "CUSTOMER", True),
                ("AWS managed key", "AWS", None),
            ])
        ]
        self.results["kms_aliases"] = [
            {"AliasName": f"alias/{name}", "TargetKeyId": f"mrk-{i:032x}"}
            for i, name in enumerate(["rds-prod", "s3-prod", "ebs-prod"])
        ]

    def _mock_monitoring(self):
        self.results["cloudwatch_alarms"] = [
            {"AlarmName": name, "StateValue": state,
             "MetricName": metric, "Namespace": ns,
             "AlarmActions": [_fake_arn("sns", "topic/security-alerts")]}
            for name, state, metric, ns in [
                ("high-cpu-prod", "OK", "CPUUtilization", "AWS/EC2"),
                ("rds-connections", "OK", "DatabaseConnections", "AWS/RDS"),
                ("4xx-errors", "ALARM", "HTTPCode_Target_4XX_Count", "AWS/ApplicationELB"),
                ("root-login-alert", "OK", "RootAccountUsage", "CloudTrailMetrics"),
                ("unauthorized-api", "OK", "UnauthorizedAttemptCount", "CloudTrailMetrics"),
            ]
        ]
        self.results["guardduty"] = [
            {"DetectorId": "abc123def456", "Status": "ENABLED",
             "FindingPublishingFrequency": "SIX_HOURS",
             "findings": [
                 {"Type": "UnauthorizedAccess:IAMUser/ConsoleLogin",
                  "Severity": 5.0, "Title": "Unusual console login",
                  "Region": "us-east-1"}
             ]}
        ]
        self.results["security_hub_findings"] = [
            {"Title": title, "Severity": {"Label": sev},
             "Compliance": {"Status": status}, "WorkflowState": "NEW"}
            for title, sev, status in [
                ("S3 bucket versioning not enabled", "MEDIUM", "FAILED"),
                ("MFA not enabled for IAM user", "HIGH", "FAILED"),
                ("CloudTrail log file validation disabled", "MEDIUM", "PASSED"),
            ]
        ]

    def _mock_vulnerability(self):
        self.results["inspector_findings"] = [
            {"findingArn": _fake_arn("inspector2", f"finding/{i:032x}"),
             "type": "PACKAGE_VULNERABILITY",
             "severity": sev, "title": title,
             "packageVulnerabilityDetails": {"vulnerabilityId": cve, "cvss": [{"baseScore": score}]}}
            for i, (title, sev, cve, score) in enumerate([
                ("CVE-2024-1234 in openssl 3.0.2", "HIGH", "CVE-2024-1234", 8.1),
                ("CVE-2024-5678 in libcurl 7.88.1", "MEDIUM", "CVE-2024-5678", 5.9),
                ("CVE-2023-9999 in python3.11", "LOW", "CVE-2023-9999", 3.1),
            ])
        ]
        self.results["patch_compliance"] = [
            {"InstanceId": f"i-{i:017x}", "PatchGroup": "prod",
             "InstalledCount": 245, "MissingCount": missing,
             "FailedCount": 0, "NotApplicableCount": 12,
             "OperationEndTime": "2026-04-22T03:00:00Z", "Operation": "Scan"}
            for i, missing in enumerate([0, 0, 2, 0, 1])
        ]

    def _mock_backup(self):
        self.results["backup_plans"] = [
            {"BackupPlanId": "plan-001", "BackupPlanName": "prod-daily",
             "CreationDate": "2024-01-01T00:00:00Z", "VersionId": "v1",
             "rules": [
                 {"RuleName": "daily-backup", "ScheduleExpression": "cron(0 5 ? * * *)",
                  "StartWindowMinutes": 60, "CompletionWindowMinutes": 120,
                  "Lifecycle": {"DeleteAfterDays": 35}}
             ]},
        ]
        self.results["backup_vaults"] = [
            {"BackupVaultName": name, "NumberOfRecoveryPoints": count,
             "EncryptionKeyArn": _fake_arn("kms", "key/mrk-0000000000000001")}
            for name, count in [("Default", 245), ("prod-vault", 180)]
        ]
        self.results["rds_backup_config"] = [
            {"DBInstanceIdentifier": "prod-postgres",
             "BackupRetentionPeriod": 35,
             "PreferredBackupWindow": "02:00-03:00",
             "DeletionProtection": True, "MultiAZ": True}
        ]


def get_mock_collectors(cloud: str, categories: list) -> dict:
    return {
        category: MockCollector(cloud=cloud, category=category,
                                simulate_error=(category == "vulnerability" and cloud == "GCP"))
        for category in categories
    }
