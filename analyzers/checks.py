"""
CloudGRC Analyzer — reads collected JSON evidence and flags suspicious findings.
Can be run post-collection or against any existing evidence directory.
"""

import json
from pathlib import Path
from datetime import datetime, timezone


def _load(filepath: Path) -> dict:
    try:
        with open(filepath) as f:
            return json.load(f)
    except Exception:
        return {}


def _age_days(date_str: str) -> int:
    try:
        if not date_str:
            return 0
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - dt).days
    except Exception:
        return 0


# ─── Check functions ──────────────────────────────────────────────────────────

def check_iam(data: dict, cloud: str) -> list:
    findings = []

    # Users without MFA
    for user in data.get("users", []):
        name = user.get("UserName") or user.get("name") or user.get("email", "unknown")
        mfa = user.get("MFAEnabled")
        if mfa is False:
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "iam",
                "resource": f"user: {name}",
                "issue": "MFA not enabled",
                "control": "IA-2(1)",
            })

    # Access keys older than 90 days
    for key in data.get("access_keys", []):
        created = key.get("CreateDate", "")
        age = _age_days(str(created))
        if age > 90:
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "iam",
                "resource": f"key: {key.get('AccessKeyId', 'unknown')} ({key.get('UserName', '')})",
                "issue": f"Access key is {age} days old (>90 day threshold)",
                "control": "IA-5",
            })

    # Service account keys (GCP)
    for sa in data.get("service_accounts", []):
        for key in sa.get("keys", []):
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "iam",
                "resource": f"service account: {sa.get('email', 'unknown')}",
                "issue": "User-managed service account key exists — prefer Workload Identity",
                "control": "IA-5",
            })

    # Overly broad IAM bindings (GCP)
    for binding in data.get("iam_policy_bindings", []):
        if binding.get("role") in ("roles/owner", "roles/editor"):
            for member in binding.get("members", []):
                if not member.startswith("serviceAccount:"):
                    findings.append({
                        "severity": "HIGH",
                        "cloud": cloud,
                        "category": "iam",
                        "resource": f"member: {member}",
                        "issue": f"Primitive role '{binding['role']}' assigned — violates least privilege",
                        "control": "AC-6",
                    })

    return findings


def check_network(data: dict, cloud: str) -> list:
    findings = []

    # AWS security groups open to world
    for sg in data.get("security_groups", []):
        name = sg.get("GroupName", sg.get("GroupId", "unknown"))
        for rule in sg.get("IpPermissions", []):
            for cidr in rule.get("IpRanges", []):
                if cidr.get("CidrIp") == "0.0.0.0/0":
                    from_port = rule.get("FromPort", 0)
                    to_port = rule.get("ToPort", 65535)
                    proto = rule.get("IpProtocol", "-1")
                    if proto == "-1" or from_port in (22, 3389) or to_port in (22, 3389):
                        findings.append({
                            "severity": "HIGH",
                            "cloud": cloud,
                            "category": "network",
                            "resource": f"security group: {name}",
                            "issue": f"Inbound rule allows 0.0.0.0/0 on port {from_port or 'all'}",
                            "control": "SC-7",
                        })

    # No VPC flow logs
    vpcs = data.get("vpcs", [])
    flow_logs = data.get("flow_logs", [])
    logged_vpcs = {fl.get("ResourceId") for fl in flow_logs}
    for vpc in vpcs:
        vpc_id = vpc.get("VpcId")
        if vpc_id and vpc_id not in logged_vpcs:
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "network",
                "resource": f"vpc: {vpc_id}",
                "issue": "VPC flow logs not enabled",
                "control": "AU-12",
            })

    # GCP firewall rules open to world
    for rule in data.get("firewall_rules", []):
        if "0.0.0.0/0" in rule.get("source_ranges", []) and not rule.get("disabled"):
            for allowed in rule.get("allowed", []):
                ports = allowed.get("ports", [])
                if not ports or any(p in ("22", "3389") for p in ports):
                    findings.append({
                        "severity": "HIGH",
                        "cloud": cloud,
                        "category": "network",
                        "resource": f"firewall: {rule.get('name', 'unknown')}",
                        "issue": f"Firewall rule allows 0.0.0.0/0 on port {ports or 'all'}",
                        "control": "SC-7",
                    })

    # Subnets with flow logs disabled (GCP)
    for subnet in data.get("subnets", []):
        if subnet.get("enable_flow_logs") is False:
            findings.append({
                "severity": "LOW",
                "cloud": cloud,
                "category": "network",
                "resource": f"subnet: {subnet.get('name', 'unknown')} ({subnet.get('region', '').split('/')[-1]})",
                "issue": "VPC flow logs not enabled on subnet",
                "control": "AU-12",
            })

    return findings


def check_storage(data: dict, cloud: str) -> list:
    findings = []

    # S3 buckets
    for bucket in data.get("s3_buckets", []):
        name = bucket.get("Name", "unknown")

        if not bucket.get("encryption"):
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "storage",
                "resource": f"s3: {name}",
                "issue": "Server-side encryption not enabled",
                "control": "SC-28",
            })

        pub = bucket.get("public_access_block") or {}
        if not all([pub.get("BlockPublicAcls"), pub.get("BlockPublicPolicy"),
                    pub.get("IgnorePublicAcls"), pub.get("RestrictPublicBuckets")]):
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "storage",
                "resource": f"s3: {name}",
                "issue": "Public access block not fully configured",
                "control": "AC-3",
            })

        if bucket.get("versioning") in (None, "Disabled", "Suspended"):
            findings.append({
                "severity": "LOW",
                "cloud": cloud,
                "category": "storage",
                "resource": f"s3: {name}",
                "issue": f"Versioning is {bucket.get('versioning', 'Disabled')}",
                "control": "CP-9",
            })

    # EBS volumes not encrypted
    for vol in data.get("ebs_volumes", []):
        if not vol.get("Encrypted"):
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "storage",
                "resource": f"ebs: {vol.get('VolumeId', 'unknown')}",
                "issue": "EBS volume not encrypted",
                "control": "SC-28",
            })

    # RDS not encrypted
    for db in data.get("rds_instances", []):
        if not db.get("StorageEncrypted"):
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "storage",
                "resource": f"rds: {db.get('DBInstanceIdentifier', 'unknown')}",
                "issue": "RDS instance storage not encrypted",
                "control": "SC-28",
            })

    # Azure storage accounts
    for acct in data.get("storage_accounts", []):
        if acct.get("allow_blob_public_access"):
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "storage",
                "resource": f"storage account: {acct.get('name', 'unknown')}",
                "issue": "Blob public access is allowed",
                "control": "AC-3",
            })
        if not acct.get("https_only"):
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "storage",
                "resource": f"storage account: {acct.get('name', 'unknown')}",
                "issue": "HTTPS-only traffic not enforced",
                "control": "SC-8",
            })

    # Azure managed disks not encrypted
    for disk in data.get("managed_disks", []):
        if not disk.get("encryption_type"):
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "storage",
                "resource": f"disk: {disk.get('name', 'unknown')}",
                "issue": "Managed disk encryption not configured",
                "control": "SC-28",
            })

    # GCS buckets
    for bucket in data.get("gcs_buckets", []):
        if not bucket.get("default_kms_key"):
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "storage",
                "resource": f"gcs: {bucket.get('name', 'unknown')}",
                "issue": "No customer-managed KMS key configured",
                "control": "SC-12",
            })

    return findings


def check_compute(data: dict, cloud: str) -> list:
    findings = []

    for instance in data.get("ec2_instances", []):
        iid = instance.get("InstanceId", "unknown")
        name = next((t["Value"] for t in instance.get("Tags", []) if t["Key"] == "Name"), iid)

        if not instance.get("IamInstanceProfile"):
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "compute",
                "resource": f"ec2: {name}",
                "issue": "No IAM instance profile attached",
                "control": "AC-3",
            })

    for instance in data.get("gce_instances", []):
        name = instance.get("name", "unknown")
        sa_list = instance.get("service_accounts", [])
        for sa in sa_list:
            if "compute@developer.gserviceaccount.com" in sa.get("email", ""):
                findings.append({
                    "severity": "MEDIUM",
                    "cloud": cloud,
                    "category": "compute",
                    "resource": f"gce: {name}",
                    "issue": "Default compute service account in use — use a dedicated SA",
                    "control": "AC-6",
                })

    return findings


def check_logging(data: dict, cloud: str) -> list:
    findings = []

    if cloud == "AWS":
        for trail in data.get("cloudtrail_trails", []):
            name = trail.get("Name", "unknown")
            status = trail.get("status", {})

            if not status.get("IsLogging"):
                findings.append({
                    "severity": "HIGH",
                    "cloud": cloud,
                    "category": "logging",
                    "resource": f"trail: {name}",
                    "issue": "CloudTrail is not actively logging",
                    "control": "AU-2",
                })

            if not trail.get("LogFileValidationEnabled"):
                findings.append({
                    "severity": "MEDIUM",
                    "cloud": cloud,
                    "category": "logging",
                    "resource": f"trail: {name}",
                    "issue": "Log file validation not enabled",
                    "control": "AU-9",
                })

            if not trail.get("IsMultiRegionTrail"):
                findings.append({
                    "severity": "MEDIUM",
                    "cloud": cloud,
                    "category": "logging",
                    "resource": f"trail: {name}",
                    "issue": "Trail is not multi-region",
                    "control": "AU-12",
                })

        for lg in data.get("cloudwatch_log_groups", []):
            retention = lg.get("retentionInDays")
            if retention and retention < 365:
                findings.append({
                    "severity": "MEDIUM",
                    "cloud": cloud,
                    "category": "logging",
                    "resource": f"log group: {lg.get('logGroupName', 'unknown')}",
                    "issue": f"Log retention is {retention} days — FedRAMP requires 1 year minimum",
                    "control": "AU-11",
                })

    if cloud == "AWS":
        recorders = data.get("config_recorders", [])
        recorder_status = data.get("config_recorder_status", [])
        if not recorders:
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "logging",
                "resource": "aws config",
                "issue": "AWS Config recorder not configured",
                "control": "CM-2",
            })
        else:
            for rs in recorder_status:
                if not rs.get("recording"):
                    findings.append({
                        "severity": "HIGH",
                        "cloud": cloud,
                        "category": "logging",
                        "resource": f"config recorder: {rs.get('name', 'default')}",
                        "issue": "AWS Config recorder is not recording",
                        "control": "CM-2",
                    })

    for sink in data.get("log_sinks", []):
        if sink.get("disabled"):
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "logging",
                "resource": f"log sink: {sink.get('name', 'unknown')}",
                "issue": "Log sink is disabled",
                "control": "AU-2",
            })

    for bucket in data.get("log_buckets", []):
        if bucket.get("retention_days", 365) < 365:
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "logging",
                "resource": f"log bucket: {bucket.get('name', 'unknown')}",
                "issue": f"Log retention is {bucket.get('retention_days')} days — minimum 365 recommended",
                "control": "AU-11",
            })

    return findings


def check_encryption(data: dict, cloud: str) -> list:
    findings = []

    for key in data.get("kms_keys", []):
        key_id = key.get("KeyId", "unknown")
        meta = key.get("metadata", {}) or {}

        if meta.get("KeyManager") == "CUSTOMER" and key.get("rotation_enabled") is False:
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "encryption",
                "resource": f"kms key: {key_id}",
                "issue": "Automatic key rotation not enabled",
                "control": "SC-12",
            })

        if meta.get("KeyState") == "Disabled":
            findings.append({
                "severity": "LOW",
                "cloud": cloud,
                "category": "encryption",
                "resource": f"kms key: {key_id}",
                "issue": "KMS key is disabled",
                "control": "SC-12",
            })

    for vault in data.get("key_vaults", []):
        if not vault.get("soft_delete_enabled"):
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "encryption",
                "resource": f"key vault: {vault.get('name', 'unknown')}",
                "issue": "Soft delete not enabled on Key Vault",
                "control": "CP-9",
            })
        if not vault.get("purge_protection_enabled"):
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "encryption",
                "resource": f"key vault: {vault.get('name', 'unknown')}",
                "issue": "Purge protection not enabled on Key Vault",
                "control": "SC-12",
            })

    # GCP KMS keys without rotation period
    if cloud == "GCP":
        for key in data.get("kms_keys", []):
            if not key.get("rotation_period"):
                findings.append({
                    "severity": "MEDIUM",
                    "cloud": cloud,
                    "category": "encryption",
                    "resource": f"kms key: {key.get('name', 'unknown')}",
                    "issue": "No automatic rotation period configured",
                    "control": "SC-12",
                })

    return findings


def check_monitoring(data: dict, cloud: str) -> list:
    findings = []

    if cloud == "AWS":
        guardduty = data.get("guardduty", [])
        if not guardduty:
            findings.append({
                "severity": "HIGH",
                "cloud": cloud,
                "category": "monitoring",
                "resource": "guardduty",
                "issue": "GuardDuty is not enabled",
                "control": "SI-4",
            })
        else:
            for detector in guardduty:
                if detector.get("Status") != "ENABLED":
                    findings.append({
                        "severity": "HIGH",
                        "cloud": cloud,
                        "category": "monitoring",
                        "resource": f"guardduty: {detector.get('DetectorId', 'unknown')}",
                        "issue": "GuardDuty detector is not enabled",
                        "control": "SI-4",
                    })

        if not data.get("cloudwatch_alarms"):
            findings.append({
                "severity": "MEDIUM",
                "cloud": cloud,
                "category": "monitoring",
                "resource": "cloudwatch",
                "issue": "No CloudWatch alarms configured",
                "control": "SI-4(2)",
            })

    if cloud == "GCP" and not data.get("alert_policies"):
        findings.append({
            "severity": "MEDIUM",
            "cloud": cloud,
            "category": "monitoring",
            "resource": "cloud monitoring",
            "issue": "No alert policies configured",
            "control": "SI-4(2)",
        })

    return findings


def check_vulnerability(data: dict, cloud: str) -> list:
    findings = []

    for f in data.get("inspector_findings", []):
        sev = f.get("severity", "")
        if sev in ("CRITICAL", "HIGH"):
            cve = f.get("packageVulnerabilityDetails", {}).get("vulnerabilityId", "unknown")
            findings.append({
                "severity": sev,
                "cloud": cloud,
                "category": "vulnerability",
                "resource": f"cve: {cve}",
                "issue": f.get("title", "Vulnerability detected"),
                "control": "SI-2",
            })

    for f in data.get("vulnerability_findings", []):
        if f.get("severity") in ("CRITICAL", "HIGH"):
            findings.append({
                "severity": f.get("severity"),
                "cloud": cloud,
                "category": "vulnerability",
                "resource": f.get("resource_name", "unknown"),
                "issue": f.get("description", "Vulnerability detected"),
                "control": "SI-2",
            })

    for f in data.get("defender_assessments", []):
        if f.get("status") == "Unhealthy" and f.get("severity") in ("High", "Critical"):
            findings.append({
                "severity": f.get("severity", "HIGH").upper(),
                "cloud": cloud,
                "category": "vulnerability",
                "resource": f.get("display_name", "unknown"),
                "issue": "Defender for Cloud assessment failed",
                "control": "RA-5",
            })

    return findings


def check_backup(data: dict, cloud: str) -> list:
    findings = []

    if cloud == "AWS":
        for db in data.get("rds_backup_config", []):
            retention = db.get("BackupRetentionPeriod", 0)
            if retention == 0:
                findings.append({
                    "severity": "HIGH",
                    "cloud": cloud,
                    "category": "backup",
                    "resource": f"rds: {db.get('DBInstanceIdentifier', 'unknown')}",
                    "issue": "Automated backups disabled (retention = 0)",
                    "control": "CP-9",
                })
            elif retention < 7:
                findings.append({
                    "severity": "MEDIUM",
                    "cloud": cloud,
                    "category": "backup",
                    "resource": f"rds: {db.get('DBInstanceIdentifier', 'unknown')}",
                    "issue": f"Backup retention is only {retention} days — recommend minimum 7",
                    "control": "CP-9",
                })

    if cloud == "AWS" and not data.get("backup_plans") and not data.get("backup_vaults"):
        findings.append({
            "severity": "MEDIUM",
            "cloud": cloud,
            "category": "backup",
            "resource": "aws backup",
            "issue": "No AWS Backup plans configured",
            "control": "CP-9",
        })

    return findings


# ─── Main analyzer ────────────────────────────────────────────────────────────

CHECKERS = {
    "iam":           check_iam,
    "network":       check_network,
    "storage":       check_storage,
    "compute":       check_compute,
    "logging":       check_logging,
    "encryption":    check_encryption,
    "monitoring":    check_monitoring,
    "vulnerability": check_vulnerability,
    "backup":        check_backup,
}


def analyze(output_dir: Path) -> list:
    """
    Walk an evidence output directory, load each JSON file,
    run the appropriate checks, and return all findings.
    """
    all_findings = []

    for json_file in output_dir.rglob("*.json"):
        if json_file.name == "MANIFEST.json":
            continue

        package = _load(json_file)
        category = package.get("metadata", {}).get("category")
        cloud = json_file.parent.name.upper()

        checker = CHECKERS.get(category)
        if checker:
            findings = checker(package.get("data", {}), cloud)
            all_findings.extend(findings)

    return all_findings
