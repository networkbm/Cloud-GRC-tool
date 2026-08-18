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
        time.sleep(random.uniform(0.3, 1.2))

        if self.simulate_error:
            self.errors.append({"action": "mock_action", "error": "Simulated permission denied"})

        prefix = {"GCP": "_gcp_", "Azure": "_azure_"}.get(self.cloud, "_mock_")
        fn = getattr(self, f"{prefix}{self.category}", None)
        if fn is None:
            fn = getattr(self, f"_mock_{self.category}", None)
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
        self.results["custom_policies"] = [
            {"PolicyName": "scoped-deploy", "Arn": _fake_arn("iam", "policy/scoped-deploy"),
             "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                 {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                  "Resource": "arn:aws:s3:::prod-app-assets/*"}]}},
            {"PolicyName": "legacy-admin", "Arn": _fake_arn("iam", "policy/legacy-admin"),
             "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                 {"Effect": "Allow", "Action": "*", "Resource": "*"}]}},
        ]
        self.results["account_summary"] = {
            "AccountMFAEnabled": 1,
            "AccountAccessKeysPresent": 0,
            "Users": 6,
            "MFADevices": 5,
        }
        self.results["saml_providers"] = [
            {"Arn": _fake_arn("iam", "saml-provider/Okta"), "ValidUntil": "2027-01-01T00:00:00Z"},
        ]
        self.results["oidc_providers"] = [
            {"Arn": _fake_arn("iam", "oidc-provider/token.actions.githubusercontent.com")},
        ]
        self.results["instance_profiles"] = [
            {"InstanceProfileName": f"profile-{r}", "Arn": _fake_arn("iam", f"instance-profile/profile-{r}")}
            for r in ["ec2-ssm", "ecs-task", "codebuild"]
        ]
        self.results["account_aliases"] = ["acme-prod"]
        self.results["access_analyzers"] = [
            {"name": "account-analyzer", "type": "ACCOUNT", "status": "ACTIVE"},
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
                ("default", "default VPC security group",
                 [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]),
            ])
        ]
        self.results["flow_logs"] = [
            {"FlowLogId": "fl-00000001", "FlowLogStatus": "ACTIVE",
             "ResourceId": "vpc-0a1b2c3d4e5f60001",
             "TrafficType": "ALL", "LogDestinationType": "cloud-watch-logs"}
        ]
        self.results["network_acls"] = [
            {"NetworkAclId": "acl-prod", "IsDefault": False, "Entries": [
                {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                 "CidrBlock": "10.0.0.0/8", "PortRange": {"From": 443, "To": 443}},
            ]},
            {"NetworkAclId": "acl-default", "IsDefault": True, "Entries": [
                {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": False,
                 "CidrBlock": "0.0.0.0/0", "PortRange": {"From": 22, "To": 22}},
            ]},
        ]
        self.results["subnets"] = [
            {"SubnetId": f"subnet-{i:08x}", "CidrBlock": f"10.0.{i}.0/24",
             "AvailabilityZone": f"us-east-1{'abc'[i%3]}",
             "MapPublicIpOnLaunch": i < 2}
            for i in range(6)
        ]
        self.results["transit_gateways"] = [
            {"TransitGatewayId": "tgw-0abc1234", "State": "available", "OwnerId": "123456789012"},
        ]
        self.results["waf_web_acls"] = [
            {"Name": "prod-waf", "Id": "abc-123", "Description": "Front-door WAF"},
        ]
        self.results["route53_hosted_zones"] = [
            {"Id": "/hostedzone/Z123", "Name": "acme.com.", "ResourceRecordSetCount": 42},
        ]
        self.results["cloudfront_distributions"] = [
            {"Id": "E1ABCDEF", "DomainName": "d123.cloudfront.net", "Enabled": True},
        ]
        self.results["api_gateways_rest"] = [
            {"id": "abc123", "name": "prod-api", "endpointConfiguration": {"types": ["PRIVATE"]},
             "policy": '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"execute-api:Invoke"}]}'},
            {"id": "def456", "name": "public-api", "endpointConfiguration": {"types": ["REGIONAL"]},
             "policy": '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"execute-api:Invoke"}]}'},
        ]
        self.results["nat_gateways"] = [
            {"NatGatewayId": "nat-0a1b2c3d4e", "State": "available",
             "SubnetId": "subnet-0a1b2c3d", "VpcId": "vpc-0a1b2c3d"},
            {"NatGatewayId": "nat-0f5e6d7c8b", "State": "pending",
             "SubnetId": "subnet-0e4f5a6b", "VpcId": "vpc-0a1b2c3d"},
        ]
        self.results["route_tables"] = [
            {"RouteTableId": "rtb-0aaaa1111", "VpcId": "vpc-0a1b2c3d",
             "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "State": "active"}],
             "Associations": [{"Main": True}]},
            {"RouteTableId": "rtb-0bbbb2222", "VpcId": "vpc-0a1b2c3d",
             "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "State": "active"},
                        {"DestinationCidrBlock": "172.16.0.0/16", "State": "blackhole"}],
             "Associations": [{"Main": False}]},
        ]
        self.results["vpc_endpoints"] = [
            {"VpcEndpointId": "vpce-0a1b2c3d", "ServiceName": "com.amazonaws.us-east-1.kms",
             "VpcEndpointType": "Interface",
             "DnsEntries": [{"DnsName": "vpce-0a1b2c3d.kms-fips.us-east-1.vpce.amazonaws.com"}]},
            {"VpcEndpointId": "vpce-0e4f5a6b", "ServiceName": "com.amazonaws.us-east-1.secretsmanager",
             "VpcEndpointType": "Interface",
             "DnsEntries": [{"DnsName": "vpce-0e4f5a6b.secretsmanager.us-east-1.vpce.amazonaws.com"}]},
        ]
        self.results["instance_connect_endpoints"] = [
            {"InstanceConnectEndpointId": "eice-0aaa1111", "State": "create-complete",
             "VpcId": "vpc-0a1b2c3d", "SubnetId": "subnet-0a1b2c3d",
             "SecurityGroupIds": ["sg-0a1b2c3d"],
             "FipsDnsName": "eice-0aaa1111.fips.ec2-instance-connect-endpoint.us-east-1.amazonaws.com"},
            {"InstanceConnectEndpointId": "eice-0bbb2222", "State": "create-complete",
             "VpcId": "vpc-0a1b2c3d", "SubnetId": "subnet-0e4f5a6b",
             "SecurityGroupIds": ["sg-0a1b2c3d"], "FipsDnsName": None},
        ]

    def _mock_storage(self):
        tls_policy = ('{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*",'
                      '"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}')
        public_acl = [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                       "Permission": "READ"}]
        self.results["s3_buckets"] = [
            {"Name": name, "encryption": enc, "versioning": ver,
             "public_access_block": {"BlockPublicAcls": True, "BlockPublicPolicy": True,
                                      "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
             "logging": log, "policy": pol, "acl": acl}
            for name, enc, ver, log, pol, acl in [
                ("prod-app-assets", {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}, "Enabled", {"TargetBucket": "prod-access-logs"}, tls_policy, []),
                ("prod-backups", {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}, "Enabled", None, tls_policy, []),
                ("staging-uploads", {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}, "Suspended", None, None, public_acl),
                ("audit-logs", {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}, "Enabled", None, tls_policy, []),
            ]
        ]
        self.results["rds_instances"] = [
            {"DBInstanceIdentifier": "prod-postgres", "DBInstanceClass": "db.r6g.large",
             "Engine": "postgres", "EngineVersion": "15.4",
             "StorageEncrypted": True, "MultiAZ": True, "PubliclyAccessible": False,
             "AutoMinorVersionUpgrade": True,
             "BackupRetentionPeriod": 35, "DeletionProtection": True},
            {"DBInstanceIdentifier": "legacy-mysql", "DBInstanceClass": "db.t3.medium",
             "Engine": "mysql", "EngineVersion": "5.7",
             "StorageEncrypted": False, "MultiAZ": False, "PubliclyAccessible": True,
             "AutoMinorVersionUpgrade": False,
             "BackupRetentionPeriod": 3, "DeletionProtection": False},
        ]
        self.results["ebs_volumes"] = [
            {"VolumeId": f"vol-{i:010x}", "Size": size, "Encrypted": enc,
             "State": "in-use", "VolumeType": "gp3"}
            for i, (size, enc) in enumerate([(100, True), (500, True), (200, False), (50, True)])
        ]
        self.results["ebs_snapshots"] = [
            {"SnapshotId": f"snap-{i:010x}", "VolumeId": f"vol-{i:010x}",
             "Encrypted": enc, "State": "completed", "VolumeSize": size,
             "StartTime": "2026-04-20T02:00:00Z"}
            for i, (size, enc) in enumerate([(100, True), (500, False), (200, True), (50, False)])
        ]
        self.results["rds_clusters"] = [
            {"DBClusterIdentifier": "prod-aurora", "Engine": "aurora-postgresql",
             "StorageEncrypted": True, "MultiAZ": True, "BackupRetentionPeriod": 14},
        ]
        self.results["efs_file_systems"] = [
            {"FileSystemId": "fs-0abc1234", "Encrypted": True, "LifeCycleState": "available",
             "NumberOfMountTargets": 3, "Policy": None},
            {"FileSystemId": "fs-0def5678", "Encrypted": True, "LifeCycleState": "available",
             "NumberOfMountTargets": 1,
             "Policy": '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"elasticfilesystem:ClientMount"}]}'},
        ]
        self.results["dynamodb_tables"] = [
            {"TableName": name, "TableStatus": "ACTIVE",
             "SSEDescription": {"Status": "ENABLED"} if enc else {}}
            for name, enc in [("sessions", True), ("audit-events", True), ("cache", False)]
        ]
        self.results["redshift_clusters"] = [
            {"ClusterIdentifier": "analytics", "Encrypted": True, "NodeType": "ra3.xlplus",
             "ClusterStatus": "available"},
        ]
        self.results["redshift_ssl"] = [
            {"ClusterIdentifier": "analytics", "require_ssl": True, "use_fips_ssl": False},
        ]
        self.results["fsx_file_systems"] = [
            {"FileSystemId": "fs-0aa11bb22", "FileSystemType": "WINDOWS",
             "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/abc-123", "Lifecycle": "AVAILABLE"},
            {"FileSystemId": "fs-0cc33dd44", "FileSystemType": "LUSTRE",
             "KmsKeyId": None, "Lifecycle": "AVAILABLE"},
        ]

    def _mock_compute(self):
        self.results["ec2_instances"] = [
            {"InstanceId": f"i-{i:017x}", "InstanceType": itype,
             "State": {"Name": "running"}, "Platform": "linux",
             "IamInstanceProfile": {"Arn": _fake_arn("iam", "instance-profile/role-ec2-ssm")},
             "MetadataOptions": {"HttpTokens": "required" if name != "bastion" else "optional",
                                 "HttpEndpoint": "enabled"},
             "PublicIpAddress": "54.12.34.56" if name == "bastion" else None,
             "SecurityGroups": ([{"GroupId": "sg-0000000003"}] if name == "bastion"
                                else [{"GroupId": "sg-0000000001"}]),
             "Tags": [{"Key": "Name", "Value": name}]}
            for i, (name, itype) in enumerate([
                ("prod-web-01", "t3.medium"), ("prod-web-02", "t3.medium"),
                ("prod-app-01", "m5.large"), ("prod-app-02", "m5.large"),
                ("bastion", "t3.micro"),
            ])
        ]
        self.results["load_balancers"] = [
            {"LoadBalancerArn": _fake_arn("elasticloadbalancing", "loadbalancer/app/prod-alb/abc123"),
             "LoadBalancerName": "prod-alb",
             "DNSName": "prod-alb-123456.us-east-1.elb.amazonaws.com",
             "Type": "application", "Scheme": "internet-facing",
             "State": {"Code": "active"},
             "Attributes": {"access_logs.s3.enabled": "true"},
             "Listeners": [{"Protocol": "HTTPS", "Port": 443,
                            "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}]},
            {"LoadBalancerArn": _fake_arn("elasticloadbalancing", "loadbalancer/app/legacy-alb/def456"),
             "LoadBalancerName": "legacy-alb",
             "DNSName": "legacy-alb-654321.us-east-1.elb.amazonaws.com",
             "Type": "application", "Scheme": "internet-facing",
             "State": {"Code": "active"},
             "Attributes": {"access_logs.s3.enabled": "false"},
             "Listeners": [{"Protocol": "HTTPS", "Port": 443,
                            "SslPolicy": "ELBSecurityPolicy-TLS-1-1-2017-01"}]},
        ]
        open_lambda = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction"}]}'
        scoped_lambda = ('{"Statement":[{"Effect":"Allow","Principal":{"Service":"apigateway.amazonaws.com"},'
                         '"Action":"lambda:InvokeFunction","Condition":{"ArnLike":{"AWS:SourceArn":"arn:aws:execute-api:*"}}}]}')
        self.results["lambda_functions"] = [
            {"FunctionName": name, "Runtime": rt, "MemorySize": 512,
             "Timeout": 30, "TracingConfig": {"Mode": "Active"},
             "policy": pol, "url_config": url}
            for name, rt, pol, url in [
                ("api-handler", "python3.12", scoped_lambda, {"AuthType": "AWS_IAM"}),
                ("image-resizer", "nodejs20.x", None, None),
                ("nightly-report", "python3.12", scoped_lambda, None),
                ("public-webhook", "go1.x", open_lambda, {"AuthType": "NONE"}),
            ]
        ]
        self.results["ecs_clusters"] = [
            {"clusterName": "prod-ecs", "status": "ACTIVE", "runningTasksCount": 24,
             "activeServicesCount": 8},
        ]
        self.results["eks_clusters"] = [
            {"name": "prod-eks", "status": "ACTIVE", "version": "1.29",
             "logging": {"clusterLogging": [{"types": ["api", "audit"], "enabled": True}]},
             "resourcesVpcConfig": {"endpointPublicAccess": True, "publicAccessCidrs": ["10.0.0.0/8"]},
             "encryptionConfig": [{"resources": ["secrets"], "provider": {"keyArn": _fake_arn("kms", "key/eks")}}]},
            {"name": "legacy-eks", "status": "ACTIVE", "version": "1.26",
             "logging": {"clusterLogging": [{"types": ["api"], "enabled": False}]},
             "resourcesVpcConfig": {"endpointPublicAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]},
             "encryptionConfig": []},
        ]
        self.results["classic_load_balancers"] = [
            {"LoadBalancerName": "legacy-elb", "Scheme": "internet-facing",
             "DNSName": "legacy-elb-1.us-east-1.elb.amazonaws.com"},
        ]
        self.results["amis"] = [
            {"ImageId": "ami-0aaa1111", "Name": "prod-baseline-2026", "Public": False},
            {"ImageId": "ami-0bbb2222", "Name": "old-shared-ami", "Public": True},
        ]
        self.results["key_pairs"] = [
            {"KeyName": name, "KeyType": "ed25519"} for name in ["bastion-key", "deploy-key"]
        ]

    def _mock_logging(self):
        self.results["cloudtrail_trails"] = [
            {"Name": "prod-trail", "S3BucketName": "audit-logs",
             "IsMultiRegionTrail": True, "LogFileValidationEnabled": True,
             "HasCustomEventSelectors": True,
             "KmsKeyId": _fake_arn("kms", "key/cloudtrail"),
             "CloudWatchLogsLogGroupArn": _fake_arn("logs", "log-group:/aws/cloudtrail/prod:*"),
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
        self.results["config_aggregators"] = [
            {"ConfigurationAggregatorName": "org-aggregator",
             "OrganizationAggregationSource": {"AllAwsRegions": True}},
        ]
        self.results["cloudtrail_event_data_stores"] = [
            {"Name": "security-lake-store", "Status": "ENABLED", "MultiRegionEnabled": True,
             "RetentionPeriod": 2555},
        ]
        self.results["log_metric_filters"] = [
            {"filterName": name, "logGroupName": "/aws/cloudtrail/prod",
             "metricTransformations": [{"metricName": name}]}
            for name in ["RootAccountUsage", "UnauthorizedApiCalls", "ConsoleSigninFailures"]
        ]

    def _mock_encryption(self):
        scoped_kms = '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"kms:*","Resource":"*"}]}'
        open_kms = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"kms:Decrypt","Resource":"*"}]}'
        self.results["kms_keys"] = [
            {"KeyId": f"mrk-{i:032x}",
             "KeyArn": _fake_arn("kms", f"key/mrk-{i:032x}"),
             "metadata": {"KeyState": "Enabled", "KeyUsage": "ENCRYPT_DECRYPT",
                           "KeyManager": mgr, "Description": desc},
             "rotation_enabled": rot,
             "policy": open_kms if i == 1 else scoped_kms}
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
        self.results["acm_certificates"] = [
            {"DomainName": dn, "Status": "ISSUED", "InUse": True,
             "NotAfter": "2026-11-01T00:00:00Z"}
            for dn in ["acme.com", "*.acme.com", "api.acme.com"]
        ]
        secret_open = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"secretsmanager:GetSecretValue"}]}'
        self.results["secrets"] = [
            {"Name": name, "ARN": _fake_arn("secretsmanager", f"secret:{name}"),
             "KmsKeyId": "alias/aws/secretsmanager", "RotationEnabled": rot,
             "ResourcePolicy": pol}
            for name, rot, pol in [("prod/db/password", True, None),
                                   ("prod/api/token", False, None),
                                   ("shared/legacy-token", True, secret_open)]
        ]
        self.results["ssm_parameters"] = [
            {"Name": name, "Type": ptype, "Tier": "Standard"}
            for name, ptype in [("/prod/db/host", "String"), ("/prod/db/password", "SecureString"),
                                ("/prod/feature-flags", "String")]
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
        self.results["security_hub_standards"] = [
            {"StandardsArn": arn, "StandardsStatus": "READY"}
            for arn in ["standards/aws-foundational-security-best-practices/v/1.0.0",
                        "standards/cis-aws-foundations-benchmark/v/1.4.0",
                        "standards/nist-800-53/v/5.0.0"]
        ]
        self.results["cloudwatch_dashboards"] = [
            {"DashboardName": name} for name in ["prod-overview", "security-ops"]
        ]
        self.results["macie_session"] = {"status": "ENABLED", "findingPublishingFrequency": "FIFTEEN_MINUTES"}
        scoped_pol = '{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"*"}]}'
        open_pol = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"SNS:Publish"}]}'
        self.results["sns_topics"] = [
            {"TopicArn": _fake_arn("sns", "security-alerts"), "Policy": scoped_pol,
             "KmsMasterKeyId": "alias/aws/sns"},
            {"TopicArn": _fake_arn("sns", "public-notifications"), "Policy": open_pol},
        ]
        self.results["sqs_queues"] = [
            {"QueueUrl": "https://sqs.us-east-1.amazonaws.com/123456789012/prod-jobs",
             "QueueArn": _fake_arn("sqs", "prod-jobs"), "Policy": scoped_pol,
             "KmsMasterKeyId": "alias/aws/sqs", "SqsManagedSseEnabled": "false"},
            {"QueueUrl": "https://sqs.us-east-1.amazonaws.com/123456789012/legacy-queue",
             "QueueArn": _fake_arn("sqs", "legacy-queue"),
             "Policy": open_pol.replace("SNS:Publish", "SQS:SendMessage"),
             "SqsManagedSseEnabled": "false"},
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
        self.results["ssm_patch_baselines"] = [
            {"BaselineId": "pb-0abc1234", "BaselineName": "prod-linux-baseline",
             "OperatingSystem": "AMAZON_LINUX_2", "DefaultBaseline": True},
        ]
        ecr_open = '{"Statement":[{"Effect":"Allow","Principal":"*","Action":"ecr:BatchGetImage"}]}'
        self.results["ecr_repositories"] = [
            {"repositoryName": name, "imageScanningConfiguration": {"scanOnPush": scan},
             "images": [], "policy": pol}
            for name, scan, pol in [
                ("api", True, None), ("worker", True, None), ("legacy-app", False, ecr_open)]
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
        self.results["dlm_lifecycle_policies"] = [
            {"PolicyId": "policy-0abc1234", "State": "ENABLED",
             "Description": "Daily EBS snapshot policy"},
        ]
        self.results["backup_jobs"] = [
            {"BackupJobId": f"job-{i:08x}", "State": state, "ResourceType": rtype,
             "BackupSizeInBytes": random.randint(10**8, 10**11)}
            for i, (state, rtype) in enumerate([
                ("COMPLETED", "EBS"), ("COMPLETED", "RDS"), ("RUNNING", "EFS"),
            ])
        ]


        recent = "2026-06-01T00:00:00Z"
        old = "2025-01-01T00:00:00Z"
        self.results["service_accounts"] = [
            {"email": f"{name}@my-demo-project.iam.gserviceaccount.com",
             "display_name": name, "disabled": False,
             "keys": ([{"name": "key-1", "key_type": "USER_MANAGED",
                        "valid_after_time": vat}] if user_key else [])}
            for name, user_key, vat in [
                ("deploy-sa", True, recent), ("monitoring-sa", False, None),
                ("workload-sa", False, None), ("legacy-sa", True, old),
            ]
        ]
        self.results["iam_policy_bindings"] = [
            {"role": "roles/owner", "members": ["user:admin@acme.com"]},
            {"role": "roles/editor", "members": ["serviceAccount:deploy-sa@my-demo-project.iam.gserviceaccount.com"]},
            {"role": "roles/viewer", "members": ["group:auditors@acme.com"]},
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
        ]
        self.results["custom_roles"] = [
            {"name": "projects/my-demo-project/roles/deployer", "title": "Deployer",
             "included_permissions": ["compute.instances.get", "compute.instances.list"]},
            {"name": "projects/my-demo-project/roles/superadmin", "title": "SuperAdmin",
             "included_permissions": ["*"]},
        ]

    def _gcp_network(self):
        self.results["vpc_networks"] = [
            {"name": "prod-vpc", "auto_create_subnetworks": False, "routing_config": "REGIONAL"},
            {"name": "default", "auto_create_subnetworks": True, "routing_config": "REGIONAL"},
        ]
        self.results["backend_services"] = [
            {"name": "prod-backend", "protocol": "HTTPS", "enable_cdn": False},
            {"name": "legacy-backend", "protocol": "HTTP", "enable_cdn": False},
        ]
        self.results["firewall_rules"] = [
            {"name": "allow-ssh-world", "network": "prod-vpc", "direction": "INGRESS",
             "disabled": False, "source_ranges": ["0.0.0.0/0"],
             "allowed": [{"ip_protocol": "tcp", "ports": ["22"]}]},
            {"name": "allow-internal", "network": "prod-vpc", "direction": "INGRESS",
             "disabled": False, "source_ranges": ["10.0.0.0/8"],
             "allowed": [{"ip_protocol": "tcp", "ports": ["443"]}]},
            {"name": "old-rule", "network": "staging-vpc", "direction": "INGRESS",
             "disabled": True, "source_ranges": ["0.0.0.0/0"],
             "allowed": [{"ip_protocol": "tcp", "ports": ["3389"]}]},
        ]
        self.results["subnets"] = [
            {"name": name, "region": f"projects/p/regions/{region}", "ip_cidr_range": cidr,
             "enable_flow_logs": flow, "private_ip_google_access": pga}
            for name, region, cidr, flow, pga in [
                ("prod-subnet", "us-central1", "10.0.1.0/24", True, True),
                ("staging-subnet", "us-central1", "10.0.2.0/24", False, False),
            ]
        ]
        self.results["forwarding_rules"] = [
            {"name": "prod-lb", "region": "us-central1", "ip_address": "34.1.2.3"},
        ]

    def _gcp_storage(self):
        self.results["gcs_buckets"] = [
            {"name": name, "location": "US", "storage_class": "STANDARD",
             "versioning_enabled": ver, "default_kms_key": kms,
             "iam_bindings": binds}
            for name, ver, kms, binds in [
                ("prod-assets", True, "projects/p/locations/us/keyRings/r/cryptoKeys/gcs",
                 [{"role": "roles/storage.objectViewer", "members": ["group:team@acme.com"]}]),
                ("prod-backups", True, "projects/p/locations/us/keyRings/r/cryptoKeys/gcs",
                 [{"role": "roles/storage.admin", "members": ["serviceAccount:backup@p.iam.gserviceaccount.com"]}]),
                ("public-site", False, None,
                 [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]),
            ]
        ]
        self.results["cloud_sql_instances"] = [
            {"name": "prod-mysql",
             "settings": {"ipConfiguration": {"requireSsl": True, "ipv4Enabled": True,
                                              "authorizedNetworks": [{"value": "10.0.0.0/8"}]}}},
            {"name": "legacy-postgres",
             "settings": {"ipConfiguration": {"requireSsl": False, "ipv4Enabled": True,
                                              "authorizedNetworks": [{"value": "0.0.0.0/0"}]}}},
        ]

    def _gcp_compute(self):
        self.results["gce_instances"] = [
            {"name": name, "zone": "us-central1-a", "status": "RUNNING",
             "service_accounts": [{"email": sa, "scopes": ["cloud-platform"]}],
             "shielded_instance_config": {"enable_secure_boot": sb, "enable_vtpm": sb,
                                          "enable_integrity_monitoring": sb},
             "metadata_items": ({"enable-oslogin": "TRUE", "block-project-ssh-keys": "TRUE",
                                 "serial-port-enable": "false"}
                                if sb else {"serial-port-enable": "true"})}
            for name, sa, sb in [
                ("prod-web-01", "web-sa@my-demo-project.iam.gserviceaccount.com", True),
                ("prod-app-01", "app-sa@my-demo-project.iam.gserviceaccount.com", True),
                ("legacy-vm", "123456-compute@developer.gserviceaccount.com", False),
            ]
        ]
        self.results["compute_disks"] = [
            {"name": name, "zone": "us-central1-a", "size_gb": 100, "status": "READY",
             "kms_key": kms}
            for name, kms in [
                ("prod-disk-1", "projects/p/locations/us/keyRings/r/cryptoKeys/disk"),
                ("prod-disk-2", "projects/p/locations/us/keyRings/r/cryptoKeys/disk"),
                ("legacy-disk", None),
            ]
        ]
        self.results["gke_clusters"] = [
            {"name": "prod-gke", "location": "us-central1", "status": "RUNNING",
             "kubernetes_version": "1.29", "node_count": 6,
             "private_cluster_config": {"enable_private_nodes": True, "enable_private_endpoint": False},
             "workload_identity_config": {"workload_pool": "my-demo-project.svc.id.goog"},
             "network_policy": {"enabled": True},
             "legacy_abac": {"enabled": False},
             "master_authorized_networks_config": {"enabled": True},
             "database_encryption": "ENCRYPTED",
             "release_channel": "REGULAR"},
            {"name": "legacy-gke", "location": "us-central1", "status": "RUNNING",
             "kubernetes_version": "1.24", "node_count": 3,
             "private_cluster_config": {"enable_private_nodes": False, "enable_private_endpoint": False},
             "workload_identity_config": {"workload_pool": None},
             "network_policy": {"enabled": False},
             "legacy_abac": {"enabled": True},
             "master_authorized_networks_config": {"enabled": False},
             "database_encryption": "DECRYPTED",
             "release_channel": "UNSPECIFIED"},
        ]

    def _gcp_logging(self):
        self.results["log_sinks"] = [
            {"name": "audit-sink", "destination": "storage.googleapis.com/audit-logs",
             "filter": "logName:cloudaudit", "disabled": False},
            {"name": "old-sink", "destination": "bigquery.googleapis.com/datasets/old",
             "filter": "", "disabled": True},
        ]
        self.results["log_buckets"] = [
            {"name": "_Default", "retention_days": 400, "locked": False, "lifecycle_state": "ACTIVE"},
            {"name": "short-term", "retention_days": 30, "locked": False, "lifecycle_state": "ACTIVE"},
        ]
        self.results["log_metrics"] = [
            {"name": "iam-policy-changes", "description": "IAM changes", "filter": "protoPayload.methodName:SetIamPolicy"},
        ]

    def _gcp_encryption(self):
        self.results["kms_key_rings"] = [
            {"name": "projects/p/locations/us/keyRings/prod", "location": "us"},
        ]
        self.results["kms_keys"] = [
            {"name": f"projects/p/locations/us/keyRings/prod/cryptoKeys/{name}",
             "purpose": "ENCRYPT_DECRYPT", "rotation_period": rot, "primary_state": state}
            for name, rot, state in [
                ("gcs-key", "7776000s", "ENABLED"), ("disk-key", "7776000s", "ENABLED"),
                ("legacy-key", None, "DISABLED"),
            ]
        ]

    def _gcp_monitoring(self):
        self.results["alert_policies"] = [
            {"name": "projects/p/alertPolicies/1", "display_name": "High CPU", "enabled": True,
             "conditions": [{"display_name": "CPU > 90%"}], "notification_channels": ["chan-1"]},
        ]
        self.results["notification_channels"] = [
            {"name": "projects/p/notificationChannels/1", "display_name": "SecOps Email",
             "type": "email", "enabled": True, "verification_status": "VERIFIED"},
            {"name": "projects/p/notificationChannels/2", "display_name": "Old Pager",
             "type": "sms", "enabled": True, "verification_status": "UNVERIFIED"},
        ]
        self.results["scc_findings"] = [
            {"name": "finding-1", "category": "PUBLIC_BUCKET_ACL", "severity": "MEDIUM",
             "state": "ACTIVE", "resource_name": "//storage.googleapis.com/staging-uploads",
             "description": "Bucket is publicly accessible"},
            {"name": "finding-2", "category": "OPEN_FIREWALL", "severity": "HIGH",
             "state": "ACTIVE", "resource_name": "//compute.googleapis.com/firewalls/allow-ssh-world",
             "description": "Firewall allows SSH from 0.0.0.0/0"},
        ]

    def _gcp_vulnerability(self):
        self.results["vulnerability_findings"] = [
            {"severity": sev, "resource_name": res, "description": desc}
            for sev, res, desc in [
                ("HIGH", "gce: legacy-vm", "OS package openssl has known CVE-2024-1234"),
                ("MEDIUM", "gke: prod-gke", "Node image out of date"),
            ]
        ]
        self.results["misconfiguration_findings"] = [
            {"severity": "MEDIUM", "category": "PUBLIC_IP_ADDRESS", "resource_name": "gce: legacy-vm"},
            {"severity": "HIGH", "category": "MFA_NOT_ENFORCED",
             "resource_name": "//cloudresourcemanager.googleapis.com/projects/my-demo-project"},
        ]

    def _gcp_backup(self):
        self.results["disk_snapshots"] = [
            {"name": f"snapshot-{i}", "status": "READY", "disk_size_gb": 100,
             "source_disk": f"prod-disk-{i}"}
            for i in range(1, 4)
        ]
        self.results["snapshot_schedules"] = [
            {"name": "daily-schedule", "region": "us-central1", "status": "READY",
             "snapshot_schedule": "0 2 * * *"},
        ]
        self.results["cloud_sql_backup_configs"] = [
            {"name": "prod-mysql", "database_version": "MYSQL_8_0",
             "backup_enabled": True, "point_in_time_recovery": True},
            {"name": "legacy-postgres", "database_version": "POSTGRES_13",
             "backup_enabled": False, "point_in_time_recovery": False},
        ]


    def _azure_iam(self):
        self.results["role_assignments"] = [
            {"id": f"/subscriptions/s/ra/{i}", "name": f"ra-{i}",
             "role_definition_id": role, "principal_id": pid,
             "principal_type": ptype, "scope": "/subscriptions/s"}
            for i, (role, ptype, pid) in enumerate([
                ("Owner", "User", "user-alice"),
                ("Contributor", "ServicePrincipal", "sp-deploy"),
                ("Reader", "Group", "grp-auditors"),
                ("b24988ac-6180-42a0-ab88-20f7382dd24c", "User", "guest-vendor-bob"),
            ])
        ]
        self.results["role_assignments"][0]["role_definition_id"] = (
            "/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/"
            "8e3af657-a8ff-443c-a75c-2fe8c4bcb635")
        self.results["role_definitions"] = [
            {"id": "/rd/owner", "name": "owner", "role_name": "Owner",
             "role_type": "BuiltInRole", "permissions": [{"actions": ["*"]}]},
            {"id": "/rd/custom", "name": "custom", "role_name": "custom-admin",
             "role_type": "CustomRole", "permissions": [{"actions": ["*"], "not_actions": []}]},
        ]
        self.results["classic_administrators"] = [
            {"email": "legacy-admin@contoso.com", "role": "CoAdministrator"},
        ]
        self.results["users"] = [
            {"id": "user-alice", "name": "alice@contoso.com", "UserName": "alice@contoso.com",
             "userType": "Member", "MFAEnabled": True, "isAdmin": True},
            {"id": "guest-vendor-bob", "name": "bob@external.com", "UserName": "bob@external.com",
             "userType": "Guest", "MFAEnabled": False, "isAdmin": False},
        ]
        self.results["directory_roles"] = [
            {"role_name": "Global Administrator",
             "role_template_id": "62e90394-69f5-4237-9190-012177145e10",
             "member_count": 4, "members": ["alice@contoso.com"]},
        ]
        self.results["conditional_access_policies"] = [
            {"name": "require-mfa-admins", "state": "enabled", "grant_mfa": True},
        ]
        self.results["app_credentials"] = [
            {"app": "prod-deploy-app", "type": "password",
             "start": "2026-07-01T00:00:00Z", "end": "2027-07-01T00:00:00Z"},
            {"app": "legacy-ci-app", "type": "password",
             "start": "2025-01-15T00:00:00Z", "end": "2026-09-01T00:00:00Z"},
            {"app": "prod-deploy-app", "type": "certificate",
             "start": "2026-06-01T00:00:00Z", "end": "2027-06-01T00:00:00Z"},
        ]
        self.results["pim_eligibility"] = []
        self.results["password_policy"] = {
            "platform": "entra",
            "MinimumPasswordLength": 8,
            "PasswordReusePrevention": 1,
            "MaxPasswordAge": 2147483647,
            "managed_domain_count": 2,
            "RequireSymbols": True,
            "RequireNumbers": True,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
            "complexity_rule": "3_of_4",
            "banned_password_check": True,
            "never_expire_user_count": 1,
            "domains": [
                {"id": "contoso.com", "authentication_type": "Managed",
                 "password_validity_days": 90},
                {"id": "contoso.onmicrosoft.com", "authentication_type": "Managed",
                 "password_validity_days": 2147483647},
            ],
        }

    def _azure_network(self):
        self.results["virtual_networks"] = [
            {"name": "prod-vnet", "location": "eastus", "address_space": ["10.0.0.0/16"],
             "subnets": [
                 {"name": "web", "vnet": "prod-vnet", "network_security_group": True},
                 {"name": "app", "vnet": "prod-vnet", "network_security_group": True},
                 {"name": "db", "vnet": "prod-vnet", "network_security_group": False},
             ]},
        ]
        self.results["network_security_groups"] = [
            {"name": "web-nsg", "id": "/nsg/web-nsg", "location": "eastus", "security_rules": [
                {"name": "allow-https", "protocol": "Tcp", "destination_port_range": "443",
                 "source_address_prefix": "Internet", "access": "Allow", "direction": "Inbound",
                 "priority": 100},
            ]},
            {"name": "mgmt-nsg", "id": "/nsg/mgmt-nsg", "location": "eastus", "security_rules": [
                {"name": "allow-rdp", "protocol": "Tcp", "destination_port_range": "3389",
                 "source_address_prefix": "Internet", "access": "Allow", "direction": "Inbound",
                 "priority": 100},
            ]},
            {"name": "db-nsg", "id": "/nsg/db-nsg", "location": "eastus", "security_rules": [
                {"name": "allow-sql", "protocol": "Tcp", "destination_port_range": "1433",
                 "source_address_prefix": "Internet", "access": "Allow", "direction": "Inbound",
                 "priority": 110},
            ]},
            {"name": "legacy-nsg", "id": "/nsg/legacy-nsg", "location": "eastus", "security_rules": [
                {"name": "allow-all", "protocol": "*", "destination_port_range": "*",
                 "source_address_prefix": "0.0.0.0/0", "access": "Allow", "direction": "Inbound",
                 "priority": 4096},
            ]},
        ]
        self.results["load_balancers"] = [
            {"name": "prod-lb", "location": "eastus"},
        ]
        self.results["application_gateways"] = [
            {"name": "prod-agw", "location": "eastus",
             "properties": {"firewallPolicy": {"id": "/policies/prod-waf"}}},
            {"name": "legacy-agw", "location": "eastus",
             "properties": {"webApplicationFirewallConfiguration": {"enabled": False}}},
        ]
        self.results["route_tables"] = [
            {"name": "app-rt", "properties": {"routes": [
                {"name": "to-appliance", "properties": {"addressPrefix": "0.0.0.0/0",
                                                        "nextHopType": "VirtualAppliance"}}]}},
            {"name": "legacy-rt", "properties": {"routes": [
                {"name": "to-internet", "properties": {"addressPrefix": "0.0.0.0/0",
                                                       "nextHopType": "Internet"}}]}},
        ]
        self.results["public_ip_addresses"] = [
            {"name": "agw-pip", "location": "eastus", "ip_address": "20.1.2.3", "associated": True},
            {"name": "orphan-pip", "location": "eastus", "ip_address": "20.4.5.6", "associated": False},
        ]
        self.results["private_endpoints"] = [
            {"name": "sql-pe", "location": "eastus",
             "targets": ["/subscriptions/s/resourceGroups/prod-rg/providers/Microsoft.Sql/servers/prod-sql"]},
            {"name": "st-pe", "location": "eastus",
             "targets": ["/subscriptions/s/resourceGroups/prod-rg/providers/Microsoft.Storage/storageAccounts/prodassets"]},
        ]
        self.results["ddos_protection_plans"] = []
        self.results["nsg_flow_logs"] = [
            {"name": "web-flow", "enabled": True, "target_resource_id": "/nsg/web-nsg",
             "retention_days": 365},
            {"name": "mgmt-flow", "enabled": False, "target_resource_id": "/nsg/mgmt-nsg",
             "retention_days": 0},
            {"name": "db-flow", "enabled": True, "target_resource_id": "/nsg/db-nsg",
             "retention_days": 90},
        ]

    def _azure_storage(self):
        self.results["storage_accounts"] = [
            {"name": name, "id": f"/subscriptions/s/resourceGroups/prod-rg/providers/Microsoft.Storage/storageAccounts/{name}",
             "location": "eastus", "kind": "StorageV2",
             "https_only": https, "minimum_tls_version": tls,
             "allow_blob_public_access": pub,
             "allow_shared_key_access": shared,
             "network_rule_set": {"default_action": net},
             "encryption": {"key_source": ksrc, "require_infrastructure_encryption": infra},
             "versioning_enabled": name != "legacypublic",
             "diagnostic_logging": name != "legacypublic"}
            for name, https, tls, pub, net, ksrc, shared, infra in [
                ("prodassets", True, "TLS1_2", False, "Deny", "Microsoft.Keyvault", False, True),
                ("prodbackups", True, "TLS1_2", False, "Deny", "Microsoft.Storage", True, False),
                ("legacypublic", False, "TLS1_0", True, "Allow", "Microsoft.Storage", True, False),
            ]
        ]
        self.results["sql_servers"] = [
            {"name": "prod-sql", "id": "/subscriptions/s/resourceGroups/prod-rg/providers/Microsoft.Sql/servers/prod-sql",
             "resource_group": "prod-rg",
             "public_network_access": "Disabled", "minimal_tls_version": "1.2",
             "auditing_enabled": True, "ad_admin_configured": True,
             "ad_only_auth": True, "firewall_allow_all": False},
            {"name": "legacy-sql", "id": "/subscriptions/s/resourceGroups/legacy-rg/providers/Microsoft.Sql/servers/legacy-sql",
             "resource_group": "legacy-rg",
             "public_network_access": "Enabled", "minimal_tls_version": "1.0",
             "auditing_enabled": False, "ad_admin_configured": False,
             "ad_only_auth": False, "firewall_allow_all": True},
        ]
        self.results["sql_databases"] = [
            {"name": "appdb", "server": "prod-sql", "tde_enabled": True, "pitr_days": 14},
            {"name": "legacydb", "server": "legacy-sql", "tde_enabled": False, "pitr_days": 3},
        ]
        self.results["postgres_flexible_servers"] = [
            {"name": "prod-pg", "id": "/subscriptions/s/postgres/prod-pg",
             "public_network_access": "Disabled"},
        ]
        self.results["mysql_flexible_servers"] = [
            {"name": "legacy-mysql", "id": "/subscriptions/s/mysql/legacy-mysql",
             "public_network_access": "Enabled"},
        ]
        self.results["managed_disks"] = [
            {"name": name, "location": "eastus", "disk_size_gb": 128,
             "encryption_type": enc, "disk_state": "Attached"}
            for name, enc in [
                ("prod-os-disk", "EncryptionAtRestWithPlatformKey"),
                ("prod-data-disk", "EncryptionAtRestWithCustomerKey"),
                ("legacy-disk", None),
            ]
        ]

    def _azure_compute(self):
        self.results["virtual_machines"] = [
            {"name": name, "id": f"/subscriptions/s/resourceGroups/prod-rg/providers/Microsoft.Compute/virtualMachines/{name}",
             "location": "eastus", "vm_size": "Standard_D2s_v3",
             "os_type": "Linux", "identity": ident, "zones": zones,
             "security_type": stype, "secure_boot": boot, "vtpm": vtpm,
             "patch_mode": patch}
            for name, ident, zones, stype, boot, vtpm, patch in [
                ("prod-web-01", "SystemAssigned", ["1"], "TrustedLaunch", True, True, "AutomaticByPlatform"),
                ("prod-app-01", "SystemAssigned", ["2"], "TrustedLaunch", True, True, "AutomaticByOS"),
                ("legacy-vm", None, [], "Standard", False, False, "Manual"),
            ]
        ]
        self.results["vm_scale_sets"] = [
            {"name": "prod-vmss", "location": "eastus", "sku": "Standard_D2s_v3", "capacity": 4,
             "zones": ["1", "2", "3"]},
            {"name": "legacy-vmss", "location": "eastus", "sku": "Standard_D2s_v3", "capacity": 2,
             "zones": []},
        ]
        self.results["aks_clusters"] = [
            {"name": "prod-aks", "location": "eastus", "kubernetes_version": "1.29",
             "enable_rbac": True,
             "api_server_access_profile": {"enable_private_cluster": True,
                                           "authorized_ip_ranges": ["203.0.113.0/24"]},
             "network_profile": {"network_policy": "azure", "network_plugin": "azure"},
             "azure_policy": True, "oms_agent": True, "azure_monitor": True,
             "workload_identity": True, "oidc_issuer": True, "etcd_kms": True},
            {"name": "legacy-aks", "location": "eastus", "kubernetes_version": "1.25",
             "enable_rbac": False,
             "api_server_access_profile": {"enable_private_cluster": False,
                                           "authorized_ip_ranges": []},
             "network_profile": {"network_policy": None, "network_plugin": "kubenet"},
             "azure_policy": False, "oms_agent": False, "azure_monitor": False,
             "workload_identity": False, "oidc_issuer": False, "etcd_kms": False},
        ]

    def _azure_logging(self):
        self.results["diagnostic_settings"] = [
            {"name": "sub-diagnostics", "workspace_id": "/workspaces/prod-law",
             "logs": [{"category": "Administrative", "enabled": True},
                      {"category": "Security", "enabled": True}]},
        ]
        self.results["log_analytics_workspaces"] = [
            {"name": "prod-law", "retention_days": 365},
            {"name": "dev-law", "retention_days": 30},
        ]
        self.results["policy_assignments"] = [
            {"name": "deny-public-ip", "display_name": "Deny public IP",
             "enforcement_mode": "Default", "scope": "/subscriptions/s"},
            {"name": "audit-tls", "display_name": "Audit TLS 1.2",
             "enforcement_mode": "Default", "scope": "/subscriptions/s"},
        ]
        self.results["policy_compliance"] = {"non_compliant": 4}

    def _azure_encryption(self):
        self.results["key_vaults"] = [
            {"name": name, "id": f"/subscriptions/s/resourceGroups/prod-rg/providers/Microsoft.KeyVault/vaults/{name}",
             "location": "eastus", "sku": sku,
             "soft_delete_enabled": sd, "purge_protection_enabled": pp,
             "rbac_authorization": rbac,
             "network_acls": {"default_action": net},
             "diagnostic_logging": diag,
             "keys": keys}
            for name, sku, sd, pp, net, rbac, diag, keys in [
                ("prod-kv", "premium", True, True, "Deny", True, True,
                 [{"name": "cmk", "rotation_enabled": True}]),
                ("shared-kv", "standard", True, False, "Allow", False, False,
                 [{"name": "legacy-key", "rotation_enabled": False}]),
            ]
        ]
        self.results["managed_hsms"] = []

    def _azure_monitoring(self):
        self.results["metric_alerts"] = [
            {"name": "high-cpu", "location": "global", "severity": 2, "enabled": True,
             "scopes": ["/subscriptions/s"]},
        ]
        self.results["activity_log_alerts"] = [
            {"name": "nsg-changes", "location": "global", "enabled": True,
             "scopes": ["/subscriptions/s"],
             "operations": ["Microsoft.Network/networkSecurityGroups/write"]},
            {"name": "policy-changes", "location": "global", "enabled": True,
             "scopes": ["/subscriptions/s"],
             "operations": ["Microsoft.Authorization/policyAssignments/write"]},
            {"name": "role-changes", "location": "global", "enabled": True,
             "scopes": ["/subscriptions/s"],
             "operations": ["Microsoft.Authorization/roleAssignments/write"]},
        ]
        self.results["action_groups"] = [
            {"name": "secops", "location": "global", "enabled": True,
             "email_receivers": 2, "sms_receivers": 0, "webhook_receivers": 1},
        ]
        self.results["defender_pricings"] = [
            {"name": name, "pricing_tier": tier}
            for name, tier in [
                ("VirtualMachines", "Standard"), ("StorageAccounts", "Standard"),
                ("KeyVaults", "Free"), ("Containers", "Free"),
            ]
        ]
        self.results["security_auto_provisioning"] = [
            {"name": "default", "properties": {"autoProvision": "On"}},
        ]
        self.results["security_contacts"] = [
            {"name": "default", "emails": 2},
        ]

    def _azure_vulnerability(self):
        self.results["defender_assessments"] = [
            {"name": f"assess-{i}", "display_name": dn, "status": status, "severity": sev}
            for i, (dn, status, sev) in enumerate([
                ("Machines should have vulnerability findings resolved", "Unhealthy", "High"),
                ("Storage accounts should restrict network access", "Unhealthy", "Medium"),
                ("MFA should be enabled on accounts", "Healthy", "High"),
            ])
        ]
        self.results["secure_scores"] = [
            {"name": "ascScore", "display_name": "ASC score", "score_percentage": 68.0,
             "current_score": 34.0, "max_score": 50.0},
        ]
        self.results["security_alerts"] = [
            {"name": "alert-1", "alert_type": "SuspiciousPowerShell", "severity": "High",
             "status": "Active", "compromised_entity": "prod-web-01"},
            {"name": "alert-2", "alert_type": "AnomalousLogin", "severity": "Medium",
             "status": "Active", "compromised_entity": "legacy-vm"},
        ]
        self.results["sub_assessments"] = [
            {"name": "sub/cve-1", "properties": {"displayName": "CVE-2024-1234 in openssl",
             "status": {"severity": "High", "code": "Unhealthy"}}},
            {"name": "sub/cve-2", "properties": {"displayName": "Outdated container base image",
             "status": {"severity": "Low", "code": "Unhealthy"}}},
        ]
        self.results["container_registries"] = [
            {"name": "prodacr", "admin_user_enabled": False,
             "public_network_access": "Disabled", "anonymous_pull_enabled": False},
            {"name": "legacyacr", "admin_user_enabled": True,
             "public_network_access": "Enabled", "anonymous_pull_enabled": True},
        ]

    def _azure_backup(self):
        self.results["recovery_services_vaults"] = [
            {"name": "prod-rsv", "location": "eastus", "sku": "Standard",
             "provisioning_state": "Succeeded", "soft_delete_enabled": True},
            {"name": "legacy-rsv", "location": "eastus", "sku": "Standard",
             "provisioning_state": "Succeeded", "soft_delete_enabled": False},
        ]
        self.results["backup_policies"] = [
            {"name": "DefaultPolicy", "backup_management_type": "AzureIaasVM"},
        ]
        self.results["backup_protected_items"] = [
            {"name": "prod-web-01",
             "protected_item_type": "Microsoft.Compute/virtualMachines",
             "source_resource_id": "/subscriptions/s/resourceGroups/prod-rg/providers/Microsoft.Compute/virtualMachines/prod-web-01"},
        ]

    def _azure_ai(self):
        self.results["openai_accounts"] = [
            {"name": "prod-openai", "kind": "OpenAI",
             "public_network_access": "Disabled", "disable_local_auth": True,
             "encryption_key_source": "Microsoft.Keyvault",
             "rai_policies": ["DefaultV2"], "diagnostic_logging": True},
            {"name": "legacy-openai", "kind": "OpenAI",
             "public_network_access": "Enabled", "disable_local_auth": False,
             "encryption_key_source": "Microsoft.CognitiveServices",
             "rai_policies": [], "diagnostic_logging": False},
        ]


    def _mock_ai(self):
        if self.cloud != "AWS":
            return
        self.results["bedrock_invocation_logging"] = None
        self.results["bedrock_guardrails"] = [
            {"id": "gr-abc123", "name": "prod-content-guardrail", "status": "READY"},
        ]
        self.results["bedrock_custom_models"] = [
            {"modelName": "support-summarizer-v2",
             "modelArn": _fake_arn("bedrock", "custom-model/support-summarizer-v2"),
             "modelKmsKeyArn": "arn:aws:kms:us-east-1:123456789012:key/def-456"},
            {"modelName": "legacy-classifier",
             "modelArn": _fake_arn("bedrock", "custom-model/legacy-classifier"),
             "modelKmsKeyArn": None},
        ]


def get_mock_collectors(cloud: str, categories: list) -> dict:
    return {
        category: MockCollector(cloud=cloud, category=category,
                                simulate_error=(category == "vulnerability" and cloud == "GCP"))
        for category in categories
    }
