"""
CloudGRC Analyzer — reads collected JSON evidence and evaluates every resource
against its NIST 800-53 control, emitting an explicit PASS / FAIL / N/A verdict.

A "finding" is simply a result whose status is FAIL. Emitting PASS results too
gives positive evidence of compliance and a real denominator (coverage), so a
"clean" category can be distinguished from one where nothing was collected.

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


def _mk(status, severity, cloud, category, resource, check, control, detail):
    return {
        "status": status,
        "severity": severity if status == "FAIL" else None,
        "cloud": cloud,
        "category": category,
        "resource": resource,
        "check": check,
        "control": control,
        "detail": detail,
    }


def _pf(passed, *, sev, cloud, category, resource, check, control,
        pass_detail, fail_detail):
    """Build a PASS or FAIL result from a boolean condition."""
    if passed:
        return _mk("PASS", None, cloud, category, resource, check, control, pass_detail)
    return _mk("FAIL", sev, cloud, category, resource, check, control, fail_detail)


def _na(cloud, category, resource, check, control, detail):
    return _mk("N/A", None, cloud, category, resource, check, control, detail)


def _statements(policy) -> list:
    """Return the Statement list from an IAM/resource policy (str or dict)."""
    doc = policy
    if isinstance(policy, str):
        try:
            doc = json.loads(policy)
        except Exception:
            return []
    if not isinstance(doc, dict):
        return []
    stmts = doc.get("Statement", [])
    return stmts if isinstance(stmts, list) else [stmts]


def _principal_public(principal) -> bool:
    """True if a policy principal grants access to everyone (*)."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        if aws == "*" or (isinstance(aws, list) and "*" in aws):
            return True
    return False


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _policy_public(policy) -> bool:
    """True if a resource policy grants access to all principals with no condition."""
    return any(
        s.get("Effect") == "Allow" and _principal_public(s.get("Principal")) and not s.get("Condition")
        for s in _statements(policy))


def _sg_open_admin_port(sg):
    """Return the open admin port if an SG allows 0.0.0.0/0 to 22/3389/all, else None."""
    for rule in sg.get("IpPermissions", []):
        for cidr in rule.get("IpRanges", []):
            if cidr.get("CidrIp") == "0.0.0.0/0":
                proto = rule.get("IpProtocol", "-1")
                from_port = rule.get("FromPort", 0)
                to_port = rule.get("ToPort", 65535)
                if proto == "-1" or from_port in (22, 3389) or to_port in (22, 3389):
                    return from_port or "all"
    return None


def check_iam(data: dict, cloud: str) -> list:
    results = []

    for user in data.get("users", []):
        name = user.get("UserName") or user.get("name") or user.get("email", "unknown")
        mfa = user.get("MFAEnabled")
        resource = f"user: {name}"
        check = "MFA enabled on user"
        if mfa is None:
            results.append(_na(cloud, "iam", resource, check, "IA-2(1)",
                               "MFA status could not be determined"))
        else:
            results.append(_pf(
                mfa is True, sev="HIGH", cloud=cloud, category="iam",
                resource=resource, check=check, control="IA-2(1)",
                pass_detail="MFA enabled",
                fail_detail="MFA not enabled"))

    for key in data.get("access_keys", []):
        age = _age_days(str(key.get("CreateDate", "")))
        resource = f"key: {key.get('AccessKeyId', 'unknown')} ({key.get('UserName', '')})"
        results.append(_pf(
            age <= 90, sev="MEDIUM", cloud=cloud, category="iam",
            resource=resource, check="Access key rotated within 90 days", control="IA-5",
            pass_detail=f"Access key is {age} days old",
            fail_detail=f"Access key is {age} days old (>90 day threshold)"))

    for sa in data.get("service_accounts", []):
        keys = sa.get("keys", [])
        resource = f"service account: {sa.get('email', 'unknown')}"
        results.append(_pf(
            len(keys) == 0, sev="MEDIUM", cloud=cloud, category="iam",
            resource=resource, check="No user-managed service account keys", control="IA-5",
            pass_detail="No user-managed keys — using Workload Identity",
            fail_detail=f"{len(keys)} user-managed key(s) exist — prefer Workload Identity"))

    for binding in data.get("iam_policy_bindings", []):
        if binding.get("role") in ("roles/owner", "roles/editor"):
            for member in binding.get("members", []):
                is_sa = member.startswith("serviceAccount:")
                results.append(_pf(
                    is_sa, sev="HIGH", cloud=cloud, category="iam",
                    resource=f"member: {member}",
                    check="No primitive roles for human principals", control="AC-6",
                    pass_detail=f"Primitive role '{binding['role']}' held by a service account",
                    fail_detail=f"Primitive role '{binding['role']}' assigned — violates least privilege"))

    pp = data.get("password_policy")
    if pp is not None:
        length = pp.get("MinimumPasswordLength", 0) or 0
        results.append(_pf(
            length >= 14, sev="MEDIUM", cloud=cloud, category="iam",
            resource="account password policy", check="Password minimum length >= 14", control="IA-5",
            pass_detail=f"Minimum length is {length}",
            fail_detail=f"Minimum length is {length} (CIS requires >= 14)"))

        reuse = pp.get("PasswordReusePrevention", 0) or 0
        results.append(_pf(
            reuse >= 24, sev="LOW", cloud=cloud, category="iam",
            resource="account password policy", check="Password reuse prevention >= 24", control="IA-5",
            pass_detail=f"Remembers last {reuse} passwords",
            fail_detail=f"Reuse prevention is {reuse} (CIS requires >= 24)"))

        max_age = pp.get("MaxPasswordAge")
        results.append(_pf(
            bool(max_age) and max_age <= 90, sev="LOW", cloud=cloud, category="iam",
            resource="account password policy", check="Password expiry <= 90 days", control="IA-5",
            pass_detail=f"Max password age is {max_age} days",
            fail_detail=f"Max password age is {max_age or 'unset'} (CIS requires <= 90)"))

        complexity = all([pp.get("RequireSymbols"), pp.get("RequireNumbers"),
                          pp.get("RequireUppercaseCharacters"), pp.get("RequireLowercaseCharacters")])
        results.append(_pf(
            complexity, sev="LOW", cloud=cloud, category="iam",
            resource="account password policy", check="Password complexity enforced", control="IA-5",
            pass_detail="Symbols, numbers, upper and lower case required",
            fail_detail="Password complexity requirements not fully enforced"))

    for pol in data.get("custom_policies", []):
        doc = pol.get("PolicyDocument")
        if doc is None:
            continue
        wildcard_admin = any(
            s.get("Effect") == "Allow"
            and "*" in _as_list(s.get("Action"))
            and "*" in _as_list(s.get("Resource"))
            for s in _statements(doc))
        results.append(_pf(
            not wildcard_admin, sev="MEDIUM", cloud=cloud, category="iam",
            resource=f"policy: {pol.get('PolicyName', 'unknown')}",
            check="No wildcard admin (Action:* on Resource:*)", control="AC-6",
            pass_detail="No full wildcard admin grant",
            fail_detail="Policy grants Action:* on Resource:* — full administrative access"))

    summary = data.get("account_summary")
    if summary is not None:
        results.append(_pf(
            summary.get("AccountMFAEnabled") == 1, sev="HIGH", cloud=cloud, category="iam",
            resource="root account", check="Root account MFA enabled", control="IA-2(1)",
            pass_detail="Root MFA enabled",
            fail_detail="Root account MFA is not enabled"))
        results.append(_pf(
            summary.get("AccountAccessKeysPresent") == 0, sev="HIGH", cloud=cloud, category="iam",
            resource="root account", check="No root account access keys", control="IA-2",
            pass_detail="No root access keys",
            fail_detail="Root account has access keys — remove them"))

    return results


def check_network(data: dict, cloud: str) -> list:
    results = []

    for sg in data.get("security_groups", []):
        name = sg.get("GroupName", sg.get("GroupId", "unknown"))
        open_port = None
        for rule in sg.get("IpPermissions", []):
            for cidr in rule.get("IpRanges", []):
                if cidr.get("CidrIp") == "0.0.0.0/0":
                    from_port = rule.get("FromPort", 0)
                    to_port = rule.get("ToPort", 65535)
                    proto = rule.get("IpProtocol", "-1")
                    if proto == "-1" or from_port in (22, 3389) or to_port in (22, 3389):
                        open_port = from_port or "all"
        results.append(_pf(
            open_port is None, sev="HIGH", cloud=cloud, category="network",
            resource=f"security group: {name}",
            check="No unrestricted ingress on admin ports", control="SC-7",
            pass_detail="No 0.0.0.0/0 ingress on admin ports",
            fail_detail=f"Inbound rule allows 0.0.0.0/0 on port {open_port}"))

        if sg.get("GroupName") == "default":
            restricted = not sg.get("IpPermissions") and not sg.get("IpPermissionsEgress")
            results.append(_pf(
                restricted, sev="MEDIUM", cloud=cloud, category="network",
                resource=f"security group: {name}",
                check="Default SG restricts all traffic", control="SC-7",
                pass_detail="Default security group has no rules",
                fail_detail="Default security group allows traffic — should restrict all"))

    flow_logs = data.get("flow_logs", [])
    logged_vpcs = {fl.get("ResourceId") for fl in flow_logs}
    for vpc in data.get("vpcs", []):
        vpc_id = vpc.get("VpcId")
        if not vpc_id:
            continue
        results.append(_pf(
            vpc_id in logged_vpcs, sev="MEDIUM", cloud=cloud, category="network",
            resource=f"vpc: {vpc_id}",
            check="VPC flow logs enabled", control="AU-12",
            pass_detail="Flow logs enabled",
            fail_detail="VPC flow logs not enabled"))

    for rule in data.get("firewall_rules", []):
        name = rule.get("name", "unknown")
        if rule.get("disabled"):
            results.append(_na(cloud, "network", f"firewall: {name}",
                               "No unrestricted firewall ingress", "SC-7",
                               "Firewall rule is disabled"))
            continue
        open_ports = None
        if "0.0.0.0/0" in rule.get("source_ranges", []):
            for allowed in rule.get("allowed", []):
                ports = allowed.get("ports", [])
                if not ports or any(p in ("22", "3389") for p in ports):
                    open_ports = ports or "all"
        results.append(_pf(
            open_ports is None, sev="HIGH", cloud=cloud, category="network",
            resource=f"firewall: {name}",
            check="No unrestricted firewall ingress", control="SC-7",
            pass_detail="No 0.0.0.0/0 ingress on admin ports",
            fail_detail=f"Firewall rule allows 0.0.0.0/0 on port {open_ports}"))

    for subnet in data.get("subnets", []):
        flag = subnet.get("enable_flow_logs")
        if flag is None:
            continue
        region = subnet.get("region", "").split("/")[-1]
        results.append(_pf(
            flag is True, sev="LOW", cloud=cloud, category="network",
            resource=f"subnet: {subnet.get('name', 'unknown')} ({region})",
            check="Subnet flow logs enabled", control="AU-12",
            pass_detail="Flow logs enabled on subnet",
            fail_detail="VPC flow logs not enabled on subnet"))

    for nacl in data.get("network_acls", []):
        nacl_id = nacl.get("NetworkAclId", "unknown")
        bad = None
        for entry in nacl.get("Entries", []):
            if (not entry.get("Egress") and entry.get("RuleAction") == "allow"
                    and entry.get("CidrBlock") == "0.0.0.0/0"):
                pr = entry.get("PortRange")
                if pr is None:
                    bad = "all"
                elif pr.get("From", 0) <= 22 <= pr.get("To", 65535) or pr.get("From", 0) <= 3389 <= pr.get("To", 65535):
                    bad = f"{pr.get('From')}-{pr.get('To')}"
        results.append(_pf(
            bad is None, sev="MEDIUM", cloud=cloud, category="network",
            resource=f"network acl: {nacl_id}",
            check="No unrestricted NACL ingress on admin ports", control="SC-7",
            pass_detail="No 0.0.0.0/0 admin-port allow entries",
            fail_detail=f"NACL allows 0.0.0.0/0 inbound on port {bad}"))

    for nsg in data.get("network_security_groups", []):
        name = nsg.get("name", "unknown")
        bad_port = None
        for rule in nsg.get("security_rules", []):
            if (rule.get("direction") == "Inbound" and rule.get("access") == "Allow"
                    and rule.get("source_address_prefix") in ("*", "0.0.0.0/0", "Internet")):
                dport = str(rule.get("destination_port_range", ""))
                if dport in ("*", "22", "3389"):
                    bad_port = dport
        results.append(_pf(
            bad_port is None, sev="HIGH", cloud=cloud, category="network",
            resource=f"nsg: {name}",
            check="No unrestricted ingress on admin ports", control="SC-7",
            pass_detail="No Internet-sourced admin-port rules",
            fail_detail=f"NSG allows Internet inbound on port {bad_port}"))

    for api in data.get("api_gateways_rest", []):
        policy = api.get("policy")
        if isinstance(policy, str):
            policy = policy.replace('\\"', '"').replace("\\/", "/")
        results.append(_pf(
            not _policy_public(policy), sev="MEDIUM", cloud=cloud, category="network",
            resource=f"api gateway: {api.get('name', api.get('id', 'unknown'))}",
            check="REST API resource policy not public", control="AC-3",
            pass_detail="No public (Principal:*) resource policy",
            fail_detail="API Gateway resource policy allows public (Principal:*) access"))

    return results


def check_storage(data: dict, cloud: str) -> list:
    results = []

    for bucket in data.get("s3_buckets", []):
        name = bucket.get("Name", "unknown")
        resource = f"s3: {name}"

        results.append(_pf(
            bool(bucket.get("encryption")), sev="HIGH", cloud=cloud, category="storage",
            resource=resource, check="Bucket encryption at rest", control="SC-28",
            pass_detail="Server-side encryption enabled",
            fail_detail="Server-side encryption not enabled"))

        pub = bucket.get("public_access_block") or {}
        blocked = all([pub.get("BlockPublicAcls"), pub.get("BlockPublicPolicy"),
                       pub.get("IgnorePublicAcls"), pub.get("RestrictPublicBuckets")])
        results.append(_pf(
            blocked, sev="HIGH", cloud=cloud, category="storage",
            resource=resource, check="Public access blocked", control="AC-3",
            pass_detail="Public access fully blocked",
            fail_detail="Public access block not fully configured"))

        versioning = bucket.get("versioning")
        results.append(_pf(
            versioning not in (None, "Disabled", "Suspended"),
            sev="LOW", cloud=cloud, category="storage",
            resource=resource, check="Versioning enabled", control="CP-9",
            pass_detail="Versioning enabled",
            fail_detail=f"Versioning is {versioning or 'Disabled'}"))

        results.append(_pf(
            bool(bucket.get("logging")), sev="LOW", cloud=cloud, category="storage",
            resource=resource, check="Server access logging enabled", control="AU-2",
            pass_detail="Access logging enabled",
            fail_detail="S3 server access logging not enabled"))

        stmts = _statements(bucket.get("policy"))
        tls_enforced = any(
            s.get("Effect") == "Deny"
            and "securetransport" in json.dumps(s.get("Condition", {})).lower()
            for s in stmts)
        results.append(_pf(
            tls_enforced, sev="MEDIUM", cloud=cloud, category="storage",
            resource=resource, check="Bucket policy enforces TLS", control="SC-8",
            pass_detail="Policy denies non-TLS (aws:SecureTransport) requests",
            fail_detail="Bucket policy does not enforce HTTPS/TLS (CIS 2.1.2)"))

        public_by_policy = any(
            s.get("Effect") == "Allow" and _principal_public(s.get("Principal")) and not s.get("Condition")
            for s in stmts)
        public_by_acl = any(
            "AllUsers" in str(g.get("Grantee", {})) or "AuthenticatedUsers" in str(g.get("Grantee", {}))
            for g in (bucket.get("acl") or []))
        results.append(_pf(
            not (public_by_policy or public_by_acl), sev="HIGH", cloud=cloud, category="storage",
            resource=resource, check="Bucket not public via policy/ACL", control="AC-3",
            pass_detail="No public bucket policy or ACL grant",
            fail_detail="Bucket is public via " + ("bucket policy" if public_by_policy else "ACL grant")))

    for vol in data.get("ebs_volumes", []):
        results.append(_pf(
            bool(vol.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"ebs: {vol.get('VolumeId', 'unknown')}",
            check="Volume encryption at rest", control="SC-28",
            pass_detail="Volume encrypted",
            fail_detail="EBS volume not encrypted"))

    for db in data.get("rds_instances", []):
        name = db.get("DBInstanceIdentifier", "unknown")
        resource = f"rds: {name}"
        results.append(_pf(
            bool(db.get("StorageEncrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=resource, check="Database encryption at rest", control="SC-28",
            pass_detail="Storage encrypted",
            fail_detail="RDS instance storage not encrypted"))
        results.append(_pf(
            not db.get("PubliclyAccessible"), sev="HIGH", cloud=cloud, category="storage",
            resource=resource, check="Database not publicly accessible", control="AC-3",
            pass_detail="Not publicly accessible",
            fail_detail="RDS instance is publicly accessible"))
        results.append(_pf(
            bool(db.get("AutoMinorVersionUpgrade")), sev="MEDIUM", cloud=cloud, category="storage",
            resource=resource, check="Auto minor version upgrade", control="SI-2",
            pass_detail="Auto minor version upgrade enabled",
            fail_detail="Automatic minor version patching not enabled"))

    for acct in data.get("storage_accounts", []):
        name = acct.get("name", "unknown")
        results.append(_pf(
            not acct.get("allow_blob_public_access"), sev="HIGH", cloud=cloud, category="storage",
            resource=f"storage account: {name}",
            check="Blob public access disabled", control="AC-3",
            pass_detail="Blob public access disabled",
            fail_detail="Blob public access is allowed"))
        results.append(_pf(
            bool(acct.get("https_only")), sev="MEDIUM", cloud=cloud, category="storage",
            resource=f"storage account: {name}",
            check="HTTPS-only enforced", control="SC-8",
            pass_detail="HTTPS-only traffic enforced",
            fail_detail="HTTPS-only traffic not enforced"))
        tls = acct.get("minimum_tls_version")
        results.append(_pf(
            tls in ("TLS1_2", "TLS1_3"), sev="MEDIUM", cloud=cloud, category="storage",
            resource=f"storage account: {name}",
            check="Minimum TLS 1.2+", control="SC-8",
            pass_detail=f"Minimum TLS is {tls}",
            fail_detail=f"Minimum TLS is {tls or 'unset'} — require TLS1_2 or higher"))
        default_action = (acct.get("network_rule_set") or {}).get("default_action")
        if default_action is not None:
            results.append(_pf(
                default_action == "Deny", sev="MEDIUM", cloud=cloud, category="storage",
                resource=f"storage account: {name}",
                check="Network access restricted (default deny)", control="SC-7",
                pass_detail="Default network action is Deny",
                fail_detail="Default network action is Allow — restrict to selected networks"))

    for disk in data.get("managed_disks", []):
        results.append(_pf(
            bool(disk.get("encryption_type")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"disk: {disk.get('name', 'unknown')}",
            check="Disk encryption at rest", control="SC-28",
            pass_detail="Disk encryption configured",
            fail_detail="Managed disk encryption not configured"))

    for bucket in data.get("gcs_buckets", []):
        gname = bucket.get("name", "unknown")
        results.append(_pf(
            bool(bucket.get("default_kms_key")), sev="MEDIUM", cloud=cloud, category="storage",
            resource=f"gcs: {gname}",
            check="Customer-managed encryption key", control="SC-12",
            pass_detail="Customer-managed KMS key configured",
            fail_detail="No customer-managed KMS key configured"))
        results.append(_pf(
            bool(bucket.get("versioning_enabled")), sev="LOW", cloud=cloud, category="storage",
            resource=f"gcs: {gname}",
            check="Object versioning enabled", control="CP-9",
            pass_detail="Versioning enabled",
            fail_detail="Object versioning not enabled"))

    for snap in data.get("ebs_snapshots", []):
        results.append(_pf(
            bool(snap.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"ebs snapshot: {snap.get('SnapshotId', 'unknown')}",
            check="Snapshot encryption at rest", control="SC-28",
            pass_detail="Snapshot encrypted",
            fail_detail="EBS snapshot not encrypted"))

    for snap in data.get("rds_snapshots", []):
        results.append(_pf(
            bool(snap.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"rds snapshot: {snap.get('DBSnapshotIdentifier', 'unknown')}",
            check="Snapshot encryption at rest", control="SC-28",
            pass_detail="Snapshot encrypted",
            fail_detail="RDS snapshot not encrypted"))

    for cluster in data.get("rds_clusters", []):
        results.append(_pf(
            bool(cluster.get("StorageEncrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"rds cluster: {cluster.get('DBClusterIdentifier', 'unknown')}",
            check="Cluster encryption at rest", control="SC-28",
            pass_detail="Cluster storage encrypted",
            fail_detail="RDS/Aurora cluster storage not encrypted"))

    for fs in data.get("efs_file_systems", []):
        fsid = fs.get("FileSystemId", "unknown")
        results.append(_pf(
            bool(fs.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"efs: {fsid}",
            check="File system encryption at rest", control="SC-28",
            pass_detail="File system encrypted",
            fail_detail="EFS file system not encrypted"))
        results.append(_pf(
            not _policy_public(fs.get("Policy")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"efs: {fsid}", check="File system not publicly accessible", control="AC-3",
            pass_detail="No public file system policy",
            fail_detail="EFS file system policy allows public (Principal:*) access"))

    for table in data.get("dynamodb_tables", []):
        sse = (table.get("SSEDescription") or {}).get("Status")
        results.append(_pf(
            sse == "ENABLED", sev="MEDIUM", cloud=cloud, category="storage",
            resource=f"dynamodb: {table.get('TableName', 'unknown')}",
            check="KMS-managed encryption", control="SC-28",
            pass_detail="KMS/CMK encryption enabled",
            fail_detail="Using AWS-owned key only — no KMS/CMK encryption"))

    for cluster in data.get("redshift_clusters", []):
        results.append(_pf(
            bool(cluster.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"redshift: {cluster.get('ClusterIdentifier', 'unknown')}",
            check="Cluster encryption at rest", control="SC-28",
            pass_detail="Cluster encrypted",
            fail_detail="Redshift cluster not encrypted"))

    for inst in data.get("cloud_sql_instances", []):
        name = inst.get("name", "unknown")
        ip_cfg = (inst.get("settings") or {}).get("ipConfiguration") or {}
        ssl_ok = bool(ip_cfg.get("requireSsl")) or ip_cfg.get("sslMode") in (
            "ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED")
        results.append(_pf(
            ssl_ok, sev="MEDIUM", cloud=cloud, category="storage",
            resource=f"cloud sql: {name}", check="SSL/TLS required", control="SC-8",
            pass_detail="SSL connections required",
            fail_detail="SSL/TLS not required for connections"))
        open_world = any(
            n.get("value") == "0.0.0.0/0" for n in (ip_cfg.get("authorizedNetworks") or [])
        )
        results.append(_pf(
            not open_world, sev="HIGH", cloud=cloud, category="storage",
            resource=f"cloud sql: {name}", check="No public database access", control="AC-3",
            pass_detail="No 0.0.0.0/0 authorized network",
            fail_detail="Authorized network allows 0.0.0.0/0"))

    return results


def check_compute(data: dict, cloud: str) -> list:
    results = []

    for instance in data.get("ec2_instances", []):
        iid = instance.get("InstanceId", "unknown")
        name = next((t["Value"] for t in instance.get("Tags", []) if t["Key"] == "Name"), iid)
        results.append(_pf(
            bool(instance.get("IamInstanceProfile")), sev="MEDIUM", cloud=cloud, category="compute",
            resource=f"ec2: {name}",
            check="IAM instance profile attached", control="AC-3",
            pass_detail="IAM instance profile attached",
            fail_detail="No IAM instance profile attached"))

        md = instance.get("MetadataOptions") or {}
        if md.get("HttpTokens") is not None:
            results.append(_pf(
                md.get("HttpTokens") == "required", sev="MEDIUM", cloud=cloud, category="compute",
                resource=f"ec2: {name}", check="IMDSv2 required", control="AC-6",
                pass_detail="IMDSv2 enforced (HttpTokens=required)",
                fail_detail="IMDSv1 allowed — require IMDSv2 (HttpTokens=required)"))

    for ami in data.get("amis", []):
        results.append(_pf(
            not ami.get("Public"), sev="HIGH", cloud=cloud, category="compute",
            resource=f"ami: {ami.get('Name', ami.get('ImageId', 'unknown'))}",
            check="AMI not publicly shared", control="AC-3",
            pass_detail="AMI is private",
            fail_detail="AMI is publicly shared"))

    for instance in data.get("gce_instances", []):
        name = instance.get("name", "unknown")
        uses_default = any(
            "compute@developer.gserviceaccount.com" in sa.get("email", "")
            for sa in instance.get("service_accounts", [])
        )
        results.append(_pf(
            not uses_default, sev="MEDIUM", cloud=cloud, category="compute",
            resource=f"gce: {name}",
            check="Dedicated service account", control="AC-6",
            pass_detail="Dedicated service account in use",
            fail_detail="Default compute service account in use — use a dedicated SA"))

    for cluster in data.get("eks_clusters", []):
        name = cluster.get("name", "unknown")
        resource = f"eks: {name}"

        cluster_logging = (cluster.get("logging") or {}).get("clusterLogging", [])
        audit_on = any(
            "audit" in (lg.get("types") or []) and lg.get("enabled")
            for lg in cluster_logging
        )
        results.append(_pf(
            audit_on, sev="MEDIUM", cloud=cloud, category="compute",
            resource=resource, check="Control plane audit logging", control="AU-2",
            pass_detail="Control plane audit logging enabled",
            fail_detail="EKS control plane audit logging not enabled"))

        vpc_cfg = cluster.get("resourcesVpcConfig") or {}
        public_open = (vpc_cfg.get("endpointPublicAccess")
                       and "0.0.0.0/0" in (vpc_cfg.get("publicAccessCidrs") or []))
        results.append(_pf(
            not public_open, sev="HIGH", cloud=cloud, category="compute",
            resource=resource, check="API server not public to 0.0.0.0/0", control="SC-7",
            pass_detail="API endpoint restricted",
            fail_detail="Public API endpoint open to 0.0.0.0/0"))

        enc = cluster.get("encryptionConfig") or []
        secrets_encrypted = any("secrets" in (e.get("resources") or []) for e in enc)
        results.append(_pf(
            secrets_encrypted, sev="MEDIUM", cloud=cloud, category="compute",
            resource=resource, check="Secrets envelope encryption (KMS)", control="SC-28",
            pass_detail="Secrets encrypted with KMS",
            fail_detail="Kubernetes secrets not envelope-encrypted with KMS"))

    for cluster in data.get("gke_clusters", []):
        name = cluster.get("name", "unknown")
        resource = f"gke: {name}"
        pcc = cluster.get("private_cluster_config") or {}
        wic = cluster.get("workload_identity_config") or {}
        npol = cluster.get("network_policy") or {}
        abac = cluster.get("legacy_abac") or {}

        results.append(_pf(
            bool(pcc.get("enable_private_nodes")), sev="MEDIUM", cloud=cloud, category="compute",
            resource=resource, check="Private nodes enabled", control="SC-7",
            pass_detail="Private nodes enabled",
            fail_detail="Nodes have public IPs — enable private nodes"))
        results.append(_pf(
            bool(wic.get("workload_pool")), sev="MEDIUM", cloud=cloud, category="compute",
            resource=resource, check="Workload Identity enabled", control="AC-6",
            pass_detail="Workload Identity configured",
            fail_detail="Workload Identity not enabled"))
        results.append(_pf(
            bool(npol.get("enabled")), sev="MEDIUM", cloud=cloud, category="compute",
            resource=resource, check="Network policy enabled", control="SC-7",
            pass_detail="Network policy enforcement enabled",
            fail_detail="Network policy enforcement not enabled"))
        results.append(_pf(
            abac.get("enabled") is False, sev="MEDIUM", cloud=cloud, category="compute",
            resource=resource, check="Legacy ABAC disabled", control="AC-3",
            pass_detail="Legacy ABAC disabled",
            fail_detail="Legacy ABAC is enabled — use RBAC instead"))

    for cluster in data.get("aks_clusters", []):
        name = cluster.get("name", "unknown")
        resource = f"aks: {name}"
        api_profile = cluster.get("api_server_access_profile") or {}
        net_profile = cluster.get("network_profile") or {}

        results.append(_pf(
            bool(cluster.get("enable_rbac")), sev="HIGH", cloud=cloud, category="compute",
            resource=resource, check="RBAC enabled", control="AC-3",
            pass_detail="Kubernetes RBAC enabled",
            fail_detail="Kubernetes RBAC not enabled"))
        results.append(_pf(
            bool(api_profile.get("enable_private_cluster")), sev="MEDIUM", cloud=cloud,
            category="compute", resource=resource,
            check="Private cluster enabled", control="SC-7",
            pass_detail="Private API server enabled",
            fail_detail="Public API server — enable private cluster"))
        results.append(_pf(
            net_profile.get("network_policy") in ("azure", "calico", "cilium"),
            sev="MEDIUM", cloud=cloud, category="compute", resource=resource,
            check="Network policy enabled", control="SC-7",
            pass_detail=f"Network policy: {net_profile.get('network_policy')}",
            fail_detail="No network policy plugin configured"))

    for fn in data.get("lambda_functions", []):
        fname = fn.get("FunctionName", "unknown")
        resource = f"lambda: {fname}"

        mode = (fn.get("TracingConfig") or {}).get("Mode")
        results.append(_pf(
            mode == "Active", sev="LOW", cloud=cloud, category="compute",
            resource=resource, check="X-Ray active tracing", control="AU-12",
            pass_detail="Active tracing enabled",
            fail_detail="X-Ray active tracing not enabled"))

        public_invoke = any(
            s.get("Effect") == "Allow" and _principal_public(s.get("Principal"))
            and not s.get("Condition")
            for s in _statements(fn.get("policy")))
        results.append(_pf(
            not public_invoke, sev="HIGH", cloud=cloud, category="compute",
            resource=resource, check="Function not publicly invokable", control="AC-3",
            pass_detail="No public (Principal:*) invoke permission",
            fail_detail="Resource policy allows public (Principal:*) invocation without a condition"))

        url = fn.get("url_config")
        if url:
            results.append(_pf(
                url.get("AuthType") != "NONE", sev="HIGH", cloud=cloud, category="compute",
                resource=resource, check="Function URL requires auth", control="SC-7",
                pass_detail=f"Function URL auth is {url.get('AuthType')}",
                fail_detail="Function URL is public (AuthType=NONE)"))

    for disk in data.get("compute_disks", []):
        results.append(_pf(
            bool(disk.get("kms_key")), sev="LOW", cloud=cloud, category="compute",
            resource=f"disk: {disk.get('name', 'unknown')}",
            check="Customer-managed disk encryption", control="SC-12",
            pass_detail="CMEK configured",
            fail_detail="Google-managed key only — no CMEK"))

    for instance in data.get("gce_instances", []):
        gname = instance.get("name", "unknown")
        sc = instance.get("shielded_instance_config") or {}
        shielded = all([sc.get("enable_secure_boot"), sc.get("enable_vtpm"),
                        sc.get("enable_integrity_monitoring")])
        results.append(_pf(
            shielded, sev="MEDIUM", cloud=cloud, category="compute",
            resource=f"gce: {gname}",
            check="Shielded VM enabled", control="SI-7",
            pass_detail="Shielded VM (secure boot + vTPM + integrity) enabled",
            fail_detail="Shielded VM features not fully enabled"))

        meta = instance.get("metadata_items") or {}
        results.append(_pf(
            str(meta.get("enable-oslogin", "")).upper() == "TRUE", sev="MEDIUM", cloud=cloud,
            category="compute", resource=f"gce: {gname}",
            check="OS Login enabled", control="AC-2",
            pass_detail="OS Login enabled",
            fail_detail="OS Login not enabled — using instance SSH keys"))
        results.append(_pf(
            str(meta.get("block-project-ssh-keys", "")).upper() == "TRUE", sev="LOW", cloud=cloud,
            category="compute", resource=f"gce: {gname}",
            check="Block project-wide SSH keys", control="AC-6",
            pass_detail="Project-wide SSH keys blocked",
            fail_detail="Project-wide SSH keys not blocked"))

    for vm in data.get("virtual_machines", []):
        results.append(_pf(
            bool(vm.get("identity")), sev="LOW", cloud=cloud, category="compute",
            resource=f"vm: {vm.get('name', 'unknown')}",
            check="Managed identity assigned", control="AC-6",
            pass_detail="Managed identity assigned",
            fail_detail="No managed identity — credentials risk"))

    return results


def check_logging(data: dict, cloud: str) -> list:
    results = []

    if cloud == "AWS":
        for trail in data.get("cloudtrail_trails", []):
            name = trail.get("Name", "unknown")
            resource = f"trail: {name}"
            status = trail.get("status", {})

            results.append(_pf(
                bool(status.get("IsLogging")), sev="HIGH", cloud=cloud, category="logging",
                resource=resource, check="CloudTrail actively logging", control="AU-2",
                pass_detail="Trail is actively logging",
                fail_detail="CloudTrail is not actively logging"))

            results.append(_pf(
                bool(trail.get("LogFileValidationEnabled")), sev="MEDIUM", cloud=cloud,
                category="logging", resource=resource,
                check="Log file validation enabled", control="AU-9",
                pass_detail="Log file validation enabled",
                fail_detail="Log file validation not enabled"))

            results.append(_pf(
                bool(trail.get("IsMultiRegionTrail")), sev="MEDIUM", cloud=cloud,
                category="logging", resource=resource,
                check="Multi-region trail", control="AU-12",
                pass_detail="Trail is multi-region",
                fail_detail="Trail is not multi-region"))

            results.append(_pf(
                bool(trail.get("KmsKeyId")), sev="MEDIUM", cloud=cloud,
                category="logging", resource=resource,
                check="Trail logs encrypted with KMS", control="SC-28",
                pass_detail="Trail encrypted with a KMS key",
                fail_detail="CloudTrail logs not encrypted with a KMS key (SSE-KMS)"))

            results.append(_pf(
                bool(trail.get("CloudWatchLogsLogGroupArn")), sev="LOW", cloud=cloud,
                category="logging", resource=resource,
                check="Trail integrated with CloudWatch Logs", control="AU-6",
                pass_detail="Delivering to CloudWatch Logs",
                fail_detail="Trail not integrated with CloudWatch Logs for monitoring"))

        for lg in data.get("cloudwatch_log_groups", []):
            retention = lg.get("retentionInDays")
            compliant = retention is None or retention >= 365
            results.append(_pf(
                compliant, sev="MEDIUM", cloud=cloud, category="logging",
                resource=f"log group: {lg.get('logGroupName', 'unknown')}",
                check="Log retention >= 1 year", control="AU-11",
                pass_detail=f"Retention is {'never-expire' if retention is None else str(retention) + ' days'}",
                fail_detail=f"Log retention is {retention} days — FedRAMP requires 1 year minimum"))

        recorders = data.get("config_recorders", [])
        recorder_status = data.get("config_recorder_status", [])
        if not recorders:
            results.append(_mk("FAIL", "HIGH", cloud, "logging", "aws config",
                               "AWS Config recording", "CM-2",
                               "AWS Config recorder not configured"))
        else:
            for rs in recorder_status:
                results.append(_pf(
                    bool(rs.get("recording")), sev="HIGH", cloud=cloud, category="logging",
                    resource=f"config recorder: {rs.get('name', 'default')}",
                    check="AWS Config recording", control="CM-2",
                    pass_detail="Config recorder is recording",
                    fail_detail="AWS Config recorder is not recording"))

        if "log_metric_filters" in data:
            blob = " ".join(
                (f.get("filterName", "") + " " + f.get("filterPattern", ""))
                for f in data["log_metric_filters"]
            ).lower()

            def _has(*needles):
                return any(n in blob for n in needles)

            for label, present, cis in [
                ("Root account usage alarm", _has("root"), "4.3"),
                ("Unauthorized API calls alarm", _has("unauthorized"), "4.4"),
                ("Console sign-in without MFA alarm", _has("mfa", "signin", "consolelogin"), "4.5"),
                ("IAM policy change alarm", _has("iam", "policy"), "4.6"),
            ]:
                results.append(_pf(
                    present, sev="MEDIUM", cloud=cloud, category="logging",
                    resource="cloudwatch metric filters",
                    check=label, control="AU-6",
                    pass_detail=f"Metric filter present (CIS {cis})",
                    fail_detail=f"No matching metric filter/alarm configured (CIS {cis})"))

    for sink in data.get("log_sinks", []):
        results.append(_pf(
            not sink.get("disabled"), sev="HIGH", cloud=cloud, category="logging",
            resource=f"log sink: {sink.get('name', 'unknown')}",
            check="Log sink enabled", control="AU-2",
            pass_detail="Log sink enabled",
            fail_detail="Log sink is disabled"))

    for bucket in data.get("log_buckets", []):
        retention = bucket.get("retention_days", 365)
        results.append(_pf(
            retention >= 365, sev="MEDIUM", cloud=cloud, category="logging",
            resource=f"log bucket: {bucket.get('name', 'unknown')}",
            check="Log retention >= 1 year", control="AU-11",
            pass_detail=f"Retention is {retention} days",
            fail_detail=f"Log retention is {retention} days — minimum 365 recommended"))

    if cloud == "AZURE":
        results.append(_pf(
            bool(data.get("diagnostic_settings")) or bool(data.get("log_profiles")),
            sev="MEDIUM", cloud=cloud, category="logging",
            resource="azure monitor", check="Subscription diagnostic logging", control="AU-2",
            pass_detail="Diagnostic settings / log profile configured",
            fail_detail="No subscription diagnostic settings configured"))

    return results


def check_encryption(data: dict, cloud: str) -> list:
    results = []

    if cloud in ("AWS", "AZURE"):
        for key in data.get("kms_keys", []):
            key_id = key.get("KeyId", "unknown")
            meta = key.get("metadata", {}) or {}
            resource = f"kms key: {key_id}"

            if meta.get("KeyManager") == "CUSTOMER":
                rot = key.get("rotation_enabled")
                if rot is None:
                    results.append(_na(cloud, "encryption", resource,
                                       "Automatic key rotation enabled", "SC-12",
                                       "Rotation status unknown"))
                else:
                    results.append(_pf(
                        rot is True, sev="MEDIUM", cloud=cloud, category="encryption",
                        resource=resource, check="Automatic key rotation enabled", control="SC-12",
                        pass_detail="Automatic rotation enabled",
                        fail_detail="Automatic key rotation not enabled"))
            else:
                results.append(_na(cloud, "encryption", resource,
                                   "Automatic key rotation enabled", "SC-12",
                                   "AWS-managed key — rotation handled by AWS"))

            results.append(_pf(
                meta.get("KeyState") != "Disabled", sev="LOW", cloud=cloud, category="encryption",
                resource=resource, check="Key is enabled", control="SC-12",
                pass_detail="Key is enabled",
                fail_detail="KMS key is disabled"))

            if key.get("policy"):
                open_to_all = any(
                    s.get("Effect") == "Allow" and _principal_public(s.get("Principal"))
                    for s in _statements(key.get("policy")))
                results.append(_pf(
                    not open_to_all, sev="MEDIUM", cloud=cloud, category="encryption",
                    resource=resource, check="Key policy not open to all principals", control="AC-6",
                    pass_detail="Key policy scoped to specific principals",
                    fail_detail="KMS key policy grants access to all principals (*)"))

    for vault in data.get("key_vaults", []):
        name = vault.get("name", "unknown")
        results.append(_pf(
            bool(vault.get("soft_delete_enabled")), sev="MEDIUM", cloud=cloud, category="encryption",
            resource=f"key vault: {name}",
            check="Soft delete enabled", control="CP-9",
            pass_detail="Soft delete enabled",
            fail_detail="Soft delete not enabled on Key Vault"))
        results.append(_pf(
            bool(vault.get("purge_protection_enabled")), sev="MEDIUM", cloud=cloud, category="encryption",
            resource=f"key vault: {name}",
            check="Purge protection enabled", control="SC-12",
            pass_detail="Purge protection enabled",
            fail_detail="Purge protection not enabled on Key Vault"))

    if cloud == "GCP":
        for key in data.get("kms_keys", []):
            results.append(_pf(
                bool(key.get("rotation_period")), sev="MEDIUM", cloud=cloud, category="encryption",
                resource=f"kms key: {key.get('name', 'unknown')}",
                check="Automatic key rotation enabled", control="SC-12",
                pass_detail="Rotation period configured",
                fail_detail="No automatic rotation period configured"))

    for cert in data.get("acm_certificates", []):
        not_after = cert.get("NotAfter", "")
        if not not_after:
            continue
        days_left = -_age_days(str(not_after))
        results.append(_pf(
            days_left > 30, sev="MEDIUM", cloud=cloud, category="encryption",
            resource=f"acm: {cert.get('DomainName', 'unknown')}",
            check="Certificate not near expiry", control="SC-12",
            pass_detail=f"{days_left} days until expiry",
            fail_detail=f"Certificate expires in {days_left} days (<30 day threshold)"))

    for secret in data.get("secrets", []):
        sname = secret.get("Name", "unknown")
        results.append(_pf(
            bool(secret.get("RotationEnabled")), sev="MEDIUM", cloud=cloud, category="encryption",
            resource=f"secret: {sname}",
            check="Secret rotation enabled", control="IA-5",
            pass_detail="Automatic rotation enabled",
            fail_detail="Automatic secret rotation not enabled"))
        results.append(_pf(
            not _policy_public(secret.get("ResourcePolicy")), sev="HIGH", cloud=cloud, category="encryption",
            resource=f"secret: {sname}", check="Secret not publicly accessible", control="AC-3",
            pass_detail="No public resource policy",
            fail_detail="Secret resource policy allows public (Principal:*) access"))

    return results


def check_monitoring(data: dict, cloud: str) -> list:
    results = []

    if cloud == "AWS":
        guardduty = data.get("guardduty", [])
        if not guardduty:
            results.append(_mk("FAIL", "HIGH", cloud, "monitoring", "guardduty",
                               "Threat detection enabled", "SI-4",
                               "GuardDuty is not enabled"))
        else:
            for detector in guardduty:
                results.append(_pf(
                    detector.get("Status") == "ENABLED", sev="HIGH", cloud=cloud,
                    category="monitoring",
                    resource=f"guardduty: {detector.get('DetectorId', 'unknown')}",
                    check="Threat detection enabled", control="SI-4",
                    pass_detail="GuardDuty detector enabled",
                    fail_detail="GuardDuty detector is not enabled"))

        results.append(_pf(
            bool(data.get("cloudwatch_alarms")), sev="MEDIUM", cloud=cloud, category="monitoring",
            resource="cloudwatch", check="Monitoring alarms configured", control="SI-4(2)",
            pass_detail=f"{len(data.get('cloudwatch_alarms', []))} CloudWatch alarm(s) configured",
            fail_detail="No CloudWatch alarms configured"))

        if "macie_session" in data:
            status = (data.get("macie_session") or {}).get("status")
            results.append(_pf(
                status == "ENABLED", sev="LOW", cloud=cloud, category="monitoring",
                resource="macie", check="Sensitive data discovery enabled", control="SI-4",
                pass_detail="Macie enabled",
                fail_detail="Macie sensitive-data discovery not enabled"))

        if "security_hub_findings" in data:
            active_high = [
                f for f in data["security_hub_findings"]
                if (f.get("Severity") or {}).get("Label") in ("HIGH", "CRITICAL")
                and (f.get("Compliance") or {}).get("Status") == "FAILED"
                and f.get("WorkflowState", "NEW") != "RESOLVED"
            ]
            for f in active_high:
                results.append(_mk(
                    "FAIL", (f.get("Severity") or {}).get("Label"), cloud, "monitoring",
                    f.get("Title", "unknown"), "No active high/critical Security Hub findings",
                    "RA-5", f.get("Title", "Security Hub control failed")))
            if not active_high:
                results.append(_mk(
                    "PASS", None, cloud, "monitoring", "security hub",
                    "No active high/critical Security Hub findings", "RA-5",
                    "No active HIGH/CRITICAL failed findings"))

        for topic in data.get("sns_topics", []):
            name = topic.get("TopicArn", "unknown").split(":")[-1]
            results.append(_pf(
                not _policy_public(topic.get("Policy")), sev="HIGH", cloud=cloud, category="monitoring",
                resource=f"sns: {name}", check="Topic not publicly accessible", control="AC-3",
                pass_detail="No public access policy",
                fail_detail="SNS topic policy allows public (Principal:*) access"))

        for q in data.get("sqs_queues", []):
            arn = q.get("QueueArn") or q.get("QueueUrl", "")
            name = arn.split(":")[-1] if ":" in arn else arn.rstrip("/").split("/")[-1]
            results.append(_pf(
                not _policy_public(q.get("Policy")), sev="HIGH", cloud=cloud, category="monitoring",
                resource=f"sqs: {name}", check="Queue not publicly accessible", control="AC-3",
                pass_detail="No public access policy",
                fail_detail="SQS queue policy allows public (Principal:*) access"))
            encrypted = bool(q.get("KmsMasterKeyId")) or str(q.get("SqsManagedSseEnabled")).lower() == "true"
            results.append(_pf(
                encrypted, sev="MEDIUM", cloud=cloud, category="monitoring",
                resource=f"sqs: {name}", check="Queue encryption at rest", control="SC-28",
                pass_detail="Server-side encryption enabled",
                fail_detail="SQS queue not encrypted at rest"))

    if cloud == "GCP":
        results.append(_pf(
            bool(data.get("alert_policies")), sev="MEDIUM", cloud=cloud, category="monitoring",
            resource="cloud monitoring", check="Monitoring alarms configured", control="SI-4(2)",
            pass_detail=f"{len(data.get('alert_policies', []))} alert policy(ies) configured",
            fail_detail="No alert policies configured"))

        if "scc_findings" in data:
            active_high = [
                f for f in data["scc_findings"]
                if f.get("severity") in ("HIGH", "CRITICAL") and f.get("state") == "ACTIVE"
            ]
            for f in active_high:
                results.append(_mk(
                    "FAIL", f.get("severity"), cloud, "monitoring",
                    f.get("resource_name", f.get("category", "unknown")),
                    "No active high/critical SCC findings", "RA-5",
                    f.get("description", f.get("category", "SCC finding"))))
            if not active_high:
                results.append(_mk(
                    "PASS", None, cloud, "monitoring", "security command center",
                    "No active high/critical SCC findings", "RA-5",
                    "No active HIGH/CRITICAL SCC findings"))

    if cloud == "AZURE":
        results.append(_pf(
            bool(data.get("metric_alerts")) or bool(data.get("activity_log_alerts")),
            sev="MEDIUM", cloud=cloud, category="monitoring",
            resource="azure monitor", check="Monitoring alerts configured", control="SI-4(2)",
            pass_detail="Metric / activity-log alerts configured",
            fail_detail="No metric or activity-log alerts configured"))
        for p in data.get("defender_pricings", []):
            results.append(_pf(
                p.get("pricing_tier") == "Standard", sev="MEDIUM", cloud=cloud,
                category="monitoring", resource=f"defender plan: {p.get('name', 'plan')}",
                check="Defender plan on Standard tier", control="RA-5",
                pass_detail="Standard tier enabled",
                fail_detail="Defender plan on Free tier — enable Standard"))

    return results


def check_vulnerability(data: dict, cloud: str) -> list:
    results = []

    if "inspector_findings" in data:
        crit_high = [f for f in data["inspector_findings"]
                     if f.get("severity") in ("CRITICAL", "HIGH")]
        for f in crit_high:
            cve = f.get("packageVulnerabilityDetails", {}).get("vulnerabilityId", "unknown")
            results.append(_mk("FAIL", f.get("severity"), cloud, "vulnerability",
                               f"cve: {cve}", "No open critical/high vulnerabilities", "SI-2",
                               f.get("title", "Vulnerability detected")))
        if not crit_high:
            results.append(_mk("PASS", None, cloud, "vulnerability", "inspector scan",
                               "No open critical/high vulnerabilities", "SI-2",
                               "No CRITICAL/HIGH Inspector findings"))

    if "vulnerability_findings" in data:
        crit_high = [f for f in data["vulnerability_findings"]
                     if f.get("severity") in ("CRITICAL", "HIGH")]
        for f in crit_high:
            results.append(_mk("FAIL", f.get("severity"), cloud, "vulnerability",
                               f.get("resource_name", "unknown"),
                               "No open critical/high vulnerabilities", "SI-2",
                               f.get("description", "Vulnerability detected")))
        if not crit_high:
            results.append(_mk("PASS", None, cloud, "vulnerability", "vulnerability scan",
                               "No open critical/high vulnerabilities", "SI-2",
                               "No CRITICAL/HIGH vulnerability findings"))

    if "defender_assessments" in data:
        unhealthy = [f for f in data["defender_assessments"]
                     if f.get("status") == "Unhealthy" and f.get("severity") in ("High", "Critical")]
        for f in unhealthy:
            results.append(_mk("FAIL", f.get("severity", "HIGH").upper(), cloud, "vulnerability",
                               f.get("display_name", "unknown"),
                               "Defender assessments healthy", "RA-5",
                               "Defender for Cloud assessment failed"))
        if not unhealthy:
            results.append(_mk("PASS", None, cloud, "vulnerability", "defender for cloud",
                               "Defender assessments healthy", "RA-5",
                               "No high/critical unhealthy Defender assessments"))

    for repo in data.get("ecr_repositories", []):
        rname = repo.get("repositoryName", "unknown")
        scan_on_push = (repo.get("imageScanningConfiguration") or {}).get("scanOnPush")
        results.append(_pf(
            bool(scan_on_push), sev="MEDIUM", cloud=cloud, category="vulnerability",
            resource=f"ecr: {rname}",
            check="Image scan on push", control="RA-5",
            pass_detail="Scan on push enabled",
            fail_detail="ECR image scan on push not enabled"))
        results.append(_pf(
            not _policy_public(repo.get("policy")), sev="HIGH", cloud=cloud, category="vulnerability",
            resource=f"ecr: {rname}", check="Repository not publicly accessible", control="AC-3",
            pass_detail="No public repository policy",
            fail_detail="ECR repository policy allows public (Principal:*) access"))

    for p in data.get("patch_compliance", []):
        missing = p.get("MissingCount") or 0
        results.append(_pf(
            missing == 0, sev="MEDIUM", cloud=cloud, category="vulnerability",
            resource=f"instance: {p.get('InstanceId', 'unknown')}",
            check="No missing patches", control="SI-2",
            pass_detail="Fully patched",
            fail_detail=f"{missing} missing patch(es)"))

    for s in data.get("secure_scores", []):
        pct = s.get("score_percentage")
        if pct is None:
            continue
        results.append(_pf(
            pct >= 50, sev="MEDIUM", cloud=cloud, category="vulnerability",
            resource=f"secure score: {s.get('display_name', 'ASC')}",
            check="Defender secure score >= 50%", control="CA-2",
            pass_detail=f"Secure score is {pct}%",
            fail_detail=f"Secure score is {pct}% — below 50% threshold"))

    if "security_alerts" in data:
        active = [
            a for a in data["security_alerts"]
            if a.get("severity") in ("High", "Critical")
            and a.get("status") not in ("Resolved", "Dismissed")
        ]
        for a in active:
            results.append(_mk(
                "FAIL", a.get("severity", "HIGH").upper(), cloud, "vulnerability",
                a.get("compromised_entity", a.get("name", "unknown")),
                "No active high/critical security alerts", "IR-4",
                a.get("alert_type", "Active Defender alert")))
        if not active:
            results.append(_mk(
                "PASS", None, cloud, "vulnerability", "defender alerts",
                "No active high/critical security alerts", "IR-4",
                "No active high/critical Defender alerts"))

    return results


def check_backup(data: dict, cloud: str) -> list:
    results = []

    if cloud == "AWS":
        for db in data.get("rds_backup_config", []):
            retention = db.get("BackupRetentionPeriod", 0)
            resource = f"rds: {db.get('DBInstanceIdentifier', 'unknown')}"
            check = "Automated backups >= 7 days"
            if retention == 0:
                results.append(_mk("FAIL", "HIGH", cloud, "backup", resource, check, "CP-9",
                                   "Automated backups disabled (retention = 0)"))
            elif retention < 7:
                results.append(_mk("FAIL", "MEDIUM", cloud, "backup", resource, check, "CP-9",
                                   f"Backup retention is only {retention} days — recommend minimum 7"))
            else:
                results.append(_mk("PASS", None, cloud, "backup", resource, check, "CP-9",
                                   f"Backup retention is {retention} days"))

        has_backup = bool(data.get("backup_plans")) or bool(data.get("backup_vaults"))
        results.append(_pf(
            has_backup, sev="MEDIUM", cloud=cloud, category="backup",
            resource="aws backup", check="Backup plans configured", control="CP-9",
            pass_detail="AWS Backup plans/vaults configured",
            fail_detail="No AWS Backup plans configured"))

    if cloud == "GCP":
        for cfg in data.get("cloud_sql_backup_configs", []):
            name = cfg.get("name", "unknown")
            results.append(_pf(
                bool(cfg.get("backup_enabled")), sev="MEDIUM", cloud=cloud, category="backup",
                resource=f"cloud sql: {name}", check="Automated backups enabled", control="CP-9",
                pass_detail="Automated backups enabled",
                fail_detail="Automated backups not enabled"))
            results.append(_pf(
                bool(cfg.get("point_in_time_recovery")), sev="LOW", cloud=cloud, category="backup",
                resource=f"cloud sql: {name}", check="Point-in-time recovery enabled", control="CP-10",
                pass_detail="PITR enabled",
                fail_detail="Point-in-time recovery not enabled"))

    if cloud == "AZURE":
        has = bool(data.get("recovery_services_vaults")) or bool(data.get("backup_policies"))
        results.append(_pf(
            has, sev="MEDIUM", cloud=cloud, category="backup",
            resource="azure backup", check="Backup configured", control="CP-9",
            pass_detail="Recovery Services vault / policies present",
            fail_detail="No Recovery Services vault or backup policies"))

    return results


def check_cross(data: dict, cloud: str) -> list:
    """Relationship checks that span categories (merged per-cloud evidence)."""
    results = []

    has_waf = bool(data.get("waf_web_acls"))
    for lb in data.get("load_balancers", []):
        if lb.get("Scheme") != "internet-facing":
            continue
        arn = lb.get("LoadBalancerArn", "")
        name = arn.split("/")[-2] if "/loadbalancer/" in arn else (lb.get("DNSName") or "alb")
        results.append(_pf(
            has_waf, sev="MEDIUM", cloud=cloud, category="compute",
            resource=f"alb: {name}",
            check="Internet-facing LB protected by WAF", control="SC-7",
            pass_detail="WAF web ACL present in account",
            fail_detail="Internet-facing load balancer with no WAF web ACL"))

    open_sgs = {sg.get("GroupId") for sg in data.get("security_groups", [])
                if _sg_open_admin_port(sg) is not None}
    for inst in data.get("ec2_instances", []):
        if not inst.get("PublicIpAddress"):
            continue
        iid = inst.get("InstanceId", "unknown")
        name = next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), iid)
        inst_sgs = {g.get("GroupId") for g in inst.get("SecurityGroups", [])}
        exposed = bool(inst_sgs & open_sgs)
        results.append(_pf(
            not exposed, sev="HIGH", cloud=cloud, category="compute",
            resource=f"ec2: {name}",
            check="Public instance not behind an open security group", control="SC-7",
            pass_detail="Public instance has no admin-port-open security group",
            fail_detail="Instance has a public IP and a security group open to 0.0.0.0/0 on an admin port"))

    return results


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
    Walk an evidence output directory, load each JSON file, run the appropriate
    checks, and return all results (PASS / FAIL / N/A) across every resource.
    Cross-resource checks run last against the merged per-cloud evidence.
    """
    all_results = []
    merged = {}

    for json_file in output_dir.rglob("*.json"):
        if json_file.name in ("MANIFEST.json", "assessment.json"):
            continue

        package = _load(json_file)
        category = package.get("metadata", {}).get("category")
        cloud = json_file.parent.name.upper()
        cat_data = package.get("data", {})

        merged.setdefault(cloud, {}).update(cat_data)

        checker = CHECKERS.get(category)
        if checker:
            all_results.extend(checker(cat_data, cloud))

    for cloud, cloud_data in merged.items():
        all_results.extend(check_cross(cloud_data, cloud))

    return all_results


def findings_only(results: list) -> list:
    """Filter a result list down to failures (the classic 'findings')."""
    return [r for r in results if r["status"] == "FAIL"]
