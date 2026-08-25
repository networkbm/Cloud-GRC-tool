"""Evaluates collected evidence against NIST 800-53 controls, emitting PASS / FAIL / N/A verdicts."""

import json
from pathlib import Path
from datetime import datetime, timezone

from analyzers.guidance import GUIDANCE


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


def _duration_days(value) -> float:
    """Parse a GCP duration like '7776000s' (or seconds) into days; -1 if unknown."""
    try:
        s = str(value).strip().rstrip("s")
        return float(s) / 86400.0
    except Exception:
        return -1


def _mk(status, severity, cloud, category, resource, check, control, detail):
    guidance = GUIDANCE.get(check, {})
    return {
        "status": status,
        "severity": severity if status == "FAIL" else None,
        "cloud": cloud,
        "category": category,
        "resource": resource,
        "check": check,
        "control": control,
        "controls": guidance.get("controls", [control]),
        "detail": detail,
        "rationale": guidance.get("rationale"),
        "assessor_note": guidance.get("note"),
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


def _weak_tls_listener(listeners):
    """Return the SSLPolicy of the first HTTPS listener allowing TLS 1.0/1.1, else None."""
    for listener in listeners:
        if listener.get("Protocol") != "HTTPS":
            continue
        policy = listener.get("SslPolicy", "")
        if "TLS-1-0" in policy or "TLS-1-1" in policy or "-1-0-" in policy or "-1-1-" in policy:
            return policy
    return None


AZURE_OWNER_ROLE_ID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
GCP_PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
AZURE_INTERNET_SOURCES = {"*", "0.0.0.0/0", "internet", "any"}
DATABASE_PORTS = [1433, 3306, 5432, 1521, 27017, 6379, 9200, 5984, 11211, 9300]


def _nsg_covers_port(dport, port: int) -> bool:
    dport = str(dport or "").strip()
    if dport == "*":
        return True
    if "-" in dport:
        try:
            lo, hi = (int(x) for x in dport.split("-", 1))
            return lo <= port <= hi
        except Exception:
            return False
    return dport == str(port)


def _members_public(members) -> bool:
    return any(m in GCP_PUBLIC_MEMBERS for m in (members or []))


def _az_prop(obj, *names):
    """Read a field from an Azure as_dict() object, trying top-level and .properties."""
    if not isinstance(obj, dict):
        return None
    props = obj.get("properties", {})
    for n in names:
        if n in obj:
            return obj[n]
        if isinstance(props, dict) and n in props:
            return props[n]
    return None


def _is_azure(cloud) -> bool:
    return str(cloud).upper() == "AZURE"


def _pe_covers(resource_id_or_name, endpoints) -> bool:
    needle = str(resource_id_or_name or "").lower()
    if not needle:
        return False
    for pe in endpoints or []:
        for target in pe.get("targets") or []:
            t = str(target).lower()
            if needle in t or t in needle:
                return True
    return False


def _nsg_all_rules(nsg) -> list:
    return list(nsg.get("security_rules") or []) + list(nsg.get("default_security_rules") or [])


def _nsg_sources(rule) -> list:
    vals = [rule.get("source_address_prefix")]
    vals.extend(rule.get("source_address_prefixes") or [])
    return [str(v).lower() for v in vals if v is not None and str(v) != ""]


def _nsg_dports(rule) -> list:
    vals = [rule.get("destination_port_range")]
    vals.extend(rule.get("destination_port_ranges") or [])
    return [v for v in vals if v is not None and str(v) != ""]


def check_iam(data: dict, cloud: str) -> list:
    results = []

    # Users without MFA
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

    # Access keys older than 90 days
    for key in data.get("access_keys", []):
        age = _age_days(str(key.get("CreateDate", "")))
        resource = f"key: {key.get('AccessKeyId', 'unknown')} ({key.get('UserName', '')})"
        results.append(_pf(
            age <= 90, sev="MEDIUM", cloud=cloud, category="iam",
            resource=resource, check="Access key rotated within 90 days", control="IA-5",
            pass_detail=f"Access key is {age} days old",
            fail_detail=f"Access key is {age} days old (>90 day threshold)"))

    # Service account keys (GCP)
    for sa in data.get("service_accounts", []):
        keys = sa.get("keys", [])
        resource = f"service account: {sa.get('email', 'unknown')}"
        results.append(_pf(
            len(keys) == 0, sev="MEDIUM", cloud=cloud, category="iam",
            resource=resource, check="No user-managed service account keys", control="IA-5",
            pass_detail="No user-managed keys — using Workload Identity",
            fail_detail=f"{len(keys)} user-managed key(s) exist — prefer Workload Identity"))

    # Overly broad IAM bindings (GCP)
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
    # Azure password policy (Entra)
    if pp is not None and _is_azure(cloud):
        length = pp.get("MinimumPasswordLength", 0) or 0
        results.append(_pf(
            length >= 14, sev="MEDIUM", cloud=cloud, category="iam",
            resource="entra password policy", check="Password minimum length >= 14", control="IA-5",
            pass_detail=f"Minimum length is {length}",
            fail_detail=f"Entra cloud minimum is {length} (FedRAMP baseline is 14; not tenant-configurable)"))
        reuse = pp.get("PasswordReusePrevention", 0) or 0
        results.append(_pf(
            reuse >= 24, sev="LOW", cloud=cloud, category="iam",
            resource="entra password policy", check="Password reuse prevention >= 24", control="IA-5",
            pass_detail=f"Remembers last {reuse} passwords",
            fail_detail=f"Entra remembers {reuse} previous password(s) (FedRAMP baseline is 24; not tenant-configurable)"))
        if pp.get("managed_domain_count") == 0:
            results.append(_na(
                cloud, "iam", "entra password policy",
                "Password expiry <= 90 days", "IA-5",
                "No managed verified domain — federated passwords are enforced at the IdP"))
        elif "MaxPasswordAge" in pp:
            max_age = pp.get("MaxPasswordAge")
            never = max_age is None or max_age <= 0 or max_age >= 2147483647
            results.append(_pf(
                not never and max_age <= 90, sev="LOW", cloud=cloud, category="iam",
                resource="entra password policy", check="Password expiry <= 90 days", control="IA-5",
                pass_detail=f"Managed domain max password age is {max_age} days",
                fail_detail=(
                    "Passwords never expire on a managed domain"
                    if never else
                    f"Max password age is {max_age} days (FedRAMP baseline is <= 90)"
                )))
        results.append(_pf(
            pp.get("complexity_rule") == "3_of_4" or all([
                pp.get("RequireSymbols"), pp.get("RequireNumbers"),
                pp.get("RequireUppercaseCharacters"), pp.get("RequireLowercaseCharacters"),
            ]),
            sev="LOW", cloud=cloud, category="iam",
            resource="entra password policy", check="Password complexity enforced", control="IA-5",
            pass_detail="Entra requires 3 of 4 character classes on cloud passwords",
            fail_detail="Password complexity is not enforced"))
        if "banned_password_check" in pp:
            results.append(_pf(
                pp.get("banned_password_check") is True, sev="MEDIUM", cloud=cloud, category="iam",
                resource="entra password policy",
                check="Banned password protection enabled", control="IA-5",
                pass_detail="Microsoft Entra Password Protection (banned list) is enabled",
                fail_detail="Banned password check is disabled — weak and known-breached passwords are allowed"))
        if "never_expire_user_count" in pp:
            n = pp.get("never_expire_user_count") or 0
            results.append(_pf(
                n == 0, sev="MEDIUM", cloud=cloud, category="iam",
                resource="entra password policy",
                check="No users exempt from password expiry", control="IA-5",
                pass_detail="No users have DisablePasswordExpiration",
                fail_detail=f"{n} user(s) have DisablePasswordExpiration — they ignore domain max age"))
    # AWS password policy
    elif pp is not None:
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

    # Custom IAM policies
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

    # Root account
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

    # Federated identity
    saml = data.get("saml_providers")
    oidc = data.get("oidc_providers")
    if saml is not None or oidc is not None:
        n = len(saml or []) + len(oidc or [])
        results.append(_pf(
            n > 0, sev="LOW", cloud=cloud, category="iam",
            resource="account: identity federation",
            check="Federated identity provider (SAML/OIDC) configured", control="IA-2",
            pass_detail=f"{n} SAML/OIDC federation provider(s) configured",
            fail_detail="No SAML/OIDC identity provider — verify workforce SSO/federation to "
                        "the approved IdP (e.g. IAM Identity Center or an external IdP)"))

    # Azure IAM
    if _is_azure(cloud) and "users" not in data:
        results.append(_na(cloud, "iam", "entra: users", "MFA enabled on user", "IA-2(1)",
                           "Entra MFA registration could not be collected"))

    # Azure classic administrators
    classic = data.get("classic_administrators")
    if classic is not None:
        results.append(_pf(
            len(classic) == 0, sev="HIGH", cloud=cloud, category="iam",
            resource="subscription: classic administrators",
            check="No classic administrators", control="AC-6",
            pass_detail="No classic (co-)administrators",
            fail_detail=f"{len(classic)} classic administrator(s) — legacy over-privileged access"))

    # Azure custom roles
    for role in data.get("role_definitions", []):
        if role.get("role_type") != "CustomRole":
            continue
        actions = [a for p in role.get("permissions", []) for a in (p.get("actions") or [])]
        results.append(_pf(
            "*" not in actions, sev="HIGH", cloud=cloud, category="iam",
            resource=f"custom role: {role.get('role_name', role.get('name', 'unknown'))}",
            check="No custom roles with wildcard permissions", control="AC-6",
            pass_detail="Custom role scopes specific actions",
            fail_detail="Custom role grants wildcard '*' actions — violates least privilege"))

    # Azure role assignments
    assignments = data.get("role_assignments")
    if assignments is not None:
        AZURE_CONTRIBUTOR_ROLE_ID = "b24988ac-6180-42a0-ab88-20f7382dd24c"
        AZURE_UAA_ROLE_ID = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
        privileged_ids = (AZURE_OWNER_ROLE_ID, AZURE_CONTRIBUTOR_ROLE_ID, AZURE_UAA_ROLE_ID)

        for a in assignments:
            if AZURE_OWNER_ROLE_ID in (a.get("role_definition_id") or "") and a.get("principal_type") == "User":
                results.append(_pf(
                    False, sev="MEDIUM", cloud=cloud, category="iam",
                    resource=f"role assignment: {a.get('principal_id', 'unknown')}",
                    check="Subscription Owner not assigned to users", control="AC-6",
                    pass_detail="",
                    fail_detail="Owner role assigned directly to a user — prefer PIM / groups / least privilege"))

        sub_owners = [a for a in assignments
                      if AZURE_OWNER_ROLE_ID in (a.get("role_definition_id") or "")
                      and str(a.get("scope", "")).rstrip("/").count("/") <= 2]
        results.append(_pf(
            0 < len(sub_owners) <= 3, sev="MEDIUM", cloud=cloud, category="iam",
            resource="subscription: owner assignments",
            check="Subscription owners within expected range", control="AC-6",
            pass_detail=f"{len(sub_owners)} subscription owner assignment(s)",
            fail_detail=f"{len(sub_owners)} subscription owner(s) — none, or more than 3 "
                        "(too few loses recoverability, too many over-grants control)"))

        guest_ids = {
            str(u.get("id"))
            for u in (data.get("users") or [])
            if str(u.get("userType", "")).lower() == "guest"
        }
        guest_upns = {
            str(u.get("UserName") or u.get("name") or "").lower()
            for u in (data.get("users") or [])
            if str(u.get("userType", "")).lower() == "guest"
        }
        if _is_azure(cloud) and "users" not in data:
            results.append(_na(
                cloud, "iam", "subscription: guest privileged access",
                "No guest accounts with privileged roles", "AC-2",
                "Entra user directory could not be read — guest status is inconclusive"))
        else:
            guest_priv = []
            for a in assignments:
                if a.get("principal_type") != "User":
                    continue
                if not any(pid in (a.get("role_definition_id") or "") for pid in privileged_ids):
                    continue
                pid = str(a.get("principal_id") or "")
                is_guest = (
                    pid in guest_ids
                    or pid.lower().startswith("guest")
                    or pid.lower() in guest_upns
                )
                if is_guest:
                    guest_priv.append(a)
            results.append(_pf(
                len(guest_priv) == 0, sev="HIGH", cloud=cloud, category="iam",
                resource="subscription: guest privileged access",
                check="No guest accounts with privileged roles", control="AC-2",
                pass_detail="No guest principals hold Owner/Contributor/UAA roles",
                fail_detail=f"{len(guest_priv)} guest account(s) hold privileged roles — review external access"))

    # Azure Global Administrator
    if "directory_roles" in data:
        ga = next((
            r for r in (data.get("directory_roles") or [])
            if str(r.get("role_template_id") or "") == "62e90394-69f5-4237-9190-012177145e10"
            or str(r.get("role_name") or "").lower() == "global administrator"
        ), None)
        n = (ga or {}).get("member_count", 0) if ga is not None else 0
        results.append(_pf(
            1 <= n <= 5, sev="HIGH", cloud=cloud, category="iam",
            resource="tenant: Global Administrator",
            check="Global Administrator count within expected range", control="AC-6",
            pass_detail=f"{n} Global Administrator(s)",
            fail_detail=f"{n} Global Administrator(s) — expect 1–5 standing members"))

    # Azure Conditional Access
    if "conditional_access_policies" in data:
        enforced_mfa = [
            p for p in (data.get("conditional_access_policies") or [])
            if str(p.get("state") or "").lower() == "enabled" and p.get("grant_mfa")
        ]
        results.append(_pf(
            len(enforced_mfa) > 0, sev="HIGH", cloud=cloud, category="iam",
            resource="tenant: Conditional Access",
            check="Conditional Access requires MFA", control="IA-2(1)",
            pass_detail=f"{len(enforced_mfa)} enabled Conditional Access policy(ies) grant MFA",
            fail_detail="No enabled Conditional Access policy requires MFA"))

    # Azure app registration credentials
    for cred in data.get("app_credentials", []):
        app = cred.get("app", "unknown")
        start = cred.get("start")
        end = cred.get("end")
        age = _age_days(str(start)) if start else 0
        days_left = -_age_days(str(end)) if end else None
        rotated = (not start or age <= 90)
        not_expiring = days_left is None or days_left > 30
        results.append(_pf(
            rotated and not_expiring, sev="MEDIUM", cloud=cloud, category="iam",
            resource=f"app credential: {app} ({cred.get('type', 'password')})",
            check="App registration credential rotated within 90 days", control="IA-5",
            pass_detail=f"Credential age {age} days" + (f", expires in {days_left} days" if days_left is not None else ""),
            fail_detail=f"Credential age {age} days" + (
                f", expires in {days_left} days" if days_left is not None else " (no expiry)"
            )))

    # Azure PIM
    if "pim_eligibility" in data:
        elig = data.get("pim_eligibility") or []
        owner_elig = any(
            "8e3af657-a8ff-443c-a75c-2fe8c4bcb635" in str(e.get("role_definition_id") or "")
            for e in elig)
        standing_owners = [
            a for a in (data.get("role_assignments") or [])
            if "8e3af657-a8ff-443c-a75c-2fe8c4bcb635" in (a.get("role_definition_id") or "")
            and a.get("principal_type") == "User"
        ]
        results.append(_pf(
            owner_elig or len(standing_owners) == 0, sev="MEDIUM", cloud=cloud, category="iam",
            resource="subscription: PIM",
            check="PIM used for privileged Azure RBAC", control="AC-6",
            pass_detail="Owner eligibility schedules present, or no standing user Owners",
            fail_detail="Standing user Owner assignments with no PIM eligibility schedules"))

    # GCP IAM
    # Service account key age (GCP)
    for sa in data.get("service_accounts", []):
        for key in sa.get("keys", []):
            age = _age_days(str(key.get("valid_after_time", "")))
            results.append(_pf(
                age <= 90, sev="MEDIUM", cloud=cloud, category="iam",
                resource=f"sa key: {sa.get('email', 'unknown')}",
                check="Service account key rotated within 90 days", control="IA-5",
                pass_detail=f"Key is {age} days old",
                fail_detail=f"User-managed key is {age} days old (>90 day threshold)"))

    # Public IAM members (GCP)
    for binding in data.get("iam_policy_bindings", []):
        if _members_public(binding.get("members")):
            results.append(_pf(
                False, sev="HIGH", cloud=cloud, category="iam",
                resource=f"iam binding: {binding.get('role', 'unknown')}",
                check="No public IAM members", control="AC-3",
                pass_detail="",
                fail_detail=f"Role {binding.get('role')} granted to allUsers/allAuthenticatedUsers — public access"))

    # GCP custom roles
    for role in data.get("custom_roles", []):
        perms = role.get("included_permissions", [])
        results.append(_pf(
            "*" not in perms, sev="MEDIUM", cloud=cloud, category="iam",
            resource=f"custom role: {role.get('title', role.get('name', 'unknown'))}",
            check="No custom roles with wildcard permissions", control="AC-6",
            pass_detail="Custom role scopes specific permissions",
            fail_detail="Custom role includes wildcard '*' permission"))

    return results


def check_network(data: dict, cloud: str) -> list:
    results = []

    # AWS security groups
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

    # AWS VPC flow logs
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

    # GCP firewall rules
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

    # GCP subnet flow logs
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

    # AWS network ACLs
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

    # Azure NSGs
    for nsg in data.get("network_security_groups", []):
        name = nsg.get("name", "unknown")
        resource = f"nsg: {name}"
        internet_rules = [
            r for r in _nsg_all_rules(nsg)
            if str(r.get("direction") or "").lower() == "inbound"
            and str(r.get("access") or "").lower() == "allow"
            and any(src in AZURE_INTERNET_SOURCES for src in _nsg_sources(r))]

        bad_port = None
        for rule in internet_rules:
            for dport in _nsg_dports(rule):
                if str(dport) in ("*", "22", "3389") or _nsg_covers_port(dport, 22) or _nsg_covers_port(dport, 3389):
                    bad_port = dport
                    break
        results.append(_pf(
            bad_port is None, sev="HIGH", cloud=cloud, category="network", resource=resource,
            check="No unrestricted ingress on admin ports", control="SC-7",
            pass_detail="No Internet-sourced admin-port rules",
            fail_detail=f"NSG allows Internet inbound on port {bad_port}"))

        db_hit = next((p for r in internet_rules for dport in _nsg_dports(r)
                       for p in DATABASE_PORTS if _nsg_covers_port(dport, p)), None)
        results.append(_pf(
            db_hit is None, sev="HIGH", cloud=cloud, category="network", resource=resource,
            check="No unrestricted ingress on database ports", control="SC-7",
            pass_detail="No Internet-sourced database-port rules",
            fail_detail=f"NSG allows Internet inbound on database port {db_hit}"))

        any_any = any(
            str(r.get("protocol") or "").lower() in ("*", "any")
            and any(str(d) == "*" for d in _nsg_dports(r))
            for r in internet_rules)
        results.append(_pf(
            not any_any, sev="HIGH", cloud=cloud, category="network", resource=resource,
            check="No allow-any NSG rule from Internet", control="SC-7",
            pass_detail="No allow-all (any port/any protocol) Internet rule",
            fail_detail="NSG has an Allow rule for any port/any protocol from the Internet"))

    # Azure NSG flow logs
    nsg_logs = data.get("nsg_flow_logs")
    if nsg_logs is not None:
        enabled_targets = {
            str(fl.get("target_resource_id") or "").lower()
            for fl in nsg_logs if fl.get("enabled")
        }
        for nsg in data.get("network_security_groups") or []:
            nid = str(nsg.get("id") or "").lower()
            covered = bool(nid) and any(nid in t or t in nid for t in enabled_targets)
            results.append(_pf(
                covered, sev="MEDIUM", cloud=cloud, category="network",
                resource=f"nsg: {nsg.get('name', 'unknown')}",
                check="NSG flow logs enabled", control="AU-12",
                pass_detail="Network Watcher flow logs enabled for this NSG",
                fail_detail="No enabled Network Watcher flow log targets this NSG"))
        for fl in nsg_logs:
            days = fl.get("retention_days")
            if days is None or not fl.get("enabled"):
                continue
            results.append(_pf(
                days >= 365 or days == 0, sev="LOW", cloud=cloud, category="network",
                resource=f"flow log: {fl.get('name', 'unknown')}",
                check="NSG flow log retention >= 1 year", control="AU-11",
                pass_detail=f"Retention is {days} days",
                fail_detail=f"Flow log retention is {days} days (AU-11 expects 365)"))

    # AWS API Gateway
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

    # AWS Instance Connect endpoints
    for ice in data.get("instance_connect_endpoints", []):
        eid = ice.get("InstanceConnectEndpointId", "unknown")
        results.append(_pf(
            bool(ice.get("FipsDnsName")), sev="MEDIUM", cloud=cloud, category="network",
            resource=f"instance connect endpoint: {eid}",
            check="Instance Connect Endpoint uses FIPS", control="SC-8",
            pass_detail="FipsDnsName present — connections use FIPS endpoint",
            fail_detail="No FipsDnsName — endpoint does not use FIPS-validated transport"))

    # AWS NAT gateways
    for nat in data.get("nat_gateways", []):
        state = nat.get("State")
        results.append(_pf(
            state == "available", sev="LOW", cloud=cloud, category="network",
            resource=f"nat gateway: {nat.get('NatGatewayId', 'unknown')}",
            check="NAT gateway available", control="SC-7",
            pass_detail="NAT gateway state is available",
            fail_detail=f"NAT gateway state is '{state}' (not available)"))

    # AWS route tables
    for rt in data.get("route_tables", []):
        if "Routes" not in rt:
            continue
        blackholed = [r for r in rt.get("Routes", []) if r.get("State") == "blackhole"]
        results.append(_pf(
            not blackholed, sev="LOW", cloud=cloud, category="network",
            resource=f"route table: {rt.get('RouteTableId', 'unknown')}",
            check="No blackhole routes", control="SC-7",
            pass_detail="All routes are active",
            fail_detail=f"{len(blackholed)} route(s) in blackhole state — target unavailable"))

    # AWS VPC endpoints
    for ep in data.get("vpc_endpoints", []):
        if ep.get("VpcEndpointType") != "Interface":
            continue
        eid = ep.get("VpcEndpointId", "unknown")
        dns_names = [d.get("DnsName", "") for d in ep.get("DnsEntries", [])]
        if not dns_names:
            results.append(_na(cloud, "network", f"vpc endpoint: {eid}",
                               "Interface VPC endpoint uses FIPS DNS", "SC-8",
                               "No DNS entries available to evaluate"))
        else:
            fips_ok = any("fips" in n.lower() or "us-gov" in n.lower() for n in dns_names)
            results.append(_pf(
                fips_ok, sev="MEDIUM", cloud=cloud, category="network",
                resource=f"vpc endpoint: {eid}",
                check="Interface VPC endpoint uses FIPS DNS", control="SC-8",
                pass_detail="Endpoint exposes a FIPS/US-GOV DNS name",
                fail_detail="No FIPS/US-GOV DNS name — endpoint may not use FIPS-validated transport"))

    # Azure network
    # Azure DDoS protection
    ddos = data.get("ddos_protection_plans")
    if ddos is not None:
        results.append(_pf(
            len(ddos) > 0, sev="MEDIUM", cloud=cloud, category="network",
            resource="subscription: DDoS protection",
            check="DDoS protection plan configured", control="SC-5",
            pass_detail=f"{len(ddos)} DDoS protection plan(s) present",
            fail_detail="No Azure DDoS Protection plan — internet-facing resources lack DDoS mitigation"))

    # Azure Application Gateway
    for agw in data.get("application_gateways", []):
        name = agw.get("name", "unknown")
        props = agw.get("properties", agw)
        waf_cfg = props.get("webApplicationFirewallConfiguration") or \
            props.get("web_application_firewall_configuration") or {}
        fw_policy = props.get("firewallPolicy") or props.get("firewall_policy")
        waf_enabled = bool(waf_cfg.get("enabled")) or bool(fw_policy)
        results.append(_pf(
            waf_enabled, sev="MEDIUM", cloud=cloud, category="network",
            resource=f"application gateway: {name}",
            check="Application Gateway WAF enabled", control="SC-7",
            pass_detail="WAF is enabled (config or firewall policy attached)",
            fail_detail="Application Gateway has no WAF — internet-facing app traffic is uninspected"))

    # Azure route tables
    for rt in data.get("route_tables", []):
        name = rt.get("name", "unknown")
        props = rt.get("properties", rt)
        internet_route = False
        for route in (props.get("routes") or []):
            rp = route.get("properties", route)
            prefix = str(rp.get("addressPrefix") or rp.get("address_prefix") or "")
            next_hop = str(rp.get("nextHopType") or rp.get("next_hop_type") or "").lower()
            if prefix == "0.0.0.0/0" and next_hop == "internet":
                internet_route = True
        results.append(_pf(
            not internet_route, sev="LOW", cloud=cloud, category="network",
            resource=f"route table: {name}",
            check="No default route to the Internet", control="SC-7",
            pass_detail="No 0.0.0.0/0 route with Internet next hop",
            fail_detail="Route table sends 0.0.0.0/0 directly to the Internet — bypasses egress controls"))

    # Azure public IP addresses
    pips = data.get("public_ip_addresses")
    if pips is not None:
        orphaned = [p for p in pips if p.get("ip_address") and not p.get("associated")]
        results.append(_pf(
            len(orphaned) == 0, sev="LOW", cloud=cloud, category="network",
            resource="subscription: public IP addresses",
            check="No orphaned public IP addresses", control="CM-8",
            pass_detail="No unassociated allocated public IPs",
            fail_detail=f"{len(orphaned)} allocated public IP(s) not associated — unmanaged attack surface"))

    # Azure private endpoints
    pe = data.get("private_endpoints")
    if pe is not None:
        targeted = any(p.get("targets") for p in pe)
        if not targeted:
            results.append(_pf(
                len(pe) > 0, sev="LOW", cloud=cloud, category="network",
                resource="subscription: private endpoints",
                check="Private endpoints in use", control="SC-7",
                pass_detail=f"{len(pe)} private endpoint(s) provide private connectivity to PaaS services",
                fail_detail="No private endpoints — PaaS services likely reached over public endpoints"))

    # Azure subnets (NSG attached)
    for vnet in data.get("virtual_networks", []):
        for subnet in vnet.get("subnets") or []:
            if isinstance(subnet, str):
                continue
            if "network_security_group" not in subnet:
                continue
            sname = subnet.get("name", "unknown")
            vname = subnet.get("vnet") or vnet.get("name", "unknown")
            results.append(_pf(
                bool(subnet.get("network_security_group")), sev="MEDIUM", cloud=cloud,
                category="network", resource=f"subnet: {vname}/{sname}",
                check="Subnet has an NSG attached", control="SC-7",
                pass_detail="NSG associated with subnet",
                fail_detail="Subnet has no NSG — traffic is not filtered at the subnet"))

    # GCP VPC networks
    for net in data.get("vpc_networks", []):
        vname = net.get("name", "unknown")
        results.append(_pf(
            net.get("auto_create_subnetworks") is False, sev="LOW", cloud=cloud, category="network",
            resource=f"vpc: {vname}",
            check="VPC not in auto-subnet mode", control="SC-7",
            pass_detail="Custom-mode VPC (subnets explicitly defined)",
            fail_detail="Auto-mode VPC creates a subnet in every region — reduce to custom mode"))
        results.append(_pf(
            vname != "default", sev="LOW", cloud=cloud, category="network",
            resource=f"vpc: {vname}",
            check="No default VPC network", control="CM-7b",
            pass_detail="Not the default network",
            fail_detail="Default VPC network in use — it ships with permissive firewall rules"))

    # GCP backend services
    for bs in data.get("backend_services", []):
        proto = (bs.get("protocol") or "").upper()
        if not proto:
            continue
        results.append(_pf(
            proto in ("HTTPS", "HTTP2", "SSL"), sev="MEDIUM", cloud=cloud, category="network",
            resource=f"backend service: {bs.get('name', 'unknown')}",
            check="Backend service uses encrypted protocol", control="SC-8",
            pass_detail=f"Protocol is {proto}",
            fail_detail=f"Backend service protocol is {proto} — traffic to backends is unencrypted"))

    # GCP private Google access
    for subnet in data.get("subnets", []):
        if "private_ip_google_access" not in subnet:
            continue
        results.append(_pf(
            bool(subnet.get("private_ip_google_access")), sev="LOW", cloud=cloud, category="network",
            resource=f"subnet: {subnet.get('name', 'unknown')} ({subnet.get('region', '')})",
            check="Subnet private Google access enabled", control="SC-7",
            pass_detail="Private Google Access enabled",
            fail_detail="Private Google Access disabled — VMs reach Google APIs over public IPs"))

    return results


def check_storage(data: dict, cloud: str) -> list:
    results = []

    # S3 buckets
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

    # EBS volumes
    for vol in data.get("ebs_volumes", []):
        results.append(_pf(
            bool(vol.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"ebs: {vol.get('VolumeId', 'unknown')}",
            check="Volume encryption at rest", control="SC-28",
            pass_detail="Volume encrypted",
            fail_detail="EBS volume not encrypted"))

    # RDS instances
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

    # Azure storage accounts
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

    # Azure managed disks
    for disk in data.get("managed_disks", []):
        results.append(_pf(
            bool(disk.get("encryption_type")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"disk: {disk.get('name', 'unknown')}",
            check="Disk encryption at rest", control="SC-28",
            pass_detail="Disk encryption configured",
            fail_detail="Managed disk encryption not configured"))

    # GCS buckets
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

    # EBS snapshots
    for snap in data.get("ebs_snapshots", []):
        results.append(_pf(
            bool(snap.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"ebs snapshot: {snap.get('SnapshotId', 'unknown')}",
            check="Snapshot encryption at rest", control="SC-28",
            pass_detail="Snapshot encrypted",
            fail_detail="EBS snapshot not encrypted"))

    # RDS snapshots
    for snap in data.get("rds_snapshots", []):
        results.append(_pf(
            bool(snap.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"rds snapshot: {snap.get('DBSnapshotIdentifier', 'unknown')}",
            check="Snapshot encryption at rest", control="SC-28",
            pass_detail="Snapshot encrypted",
            fail_detail="RDS snapshot not encrypted"))

    # RDS / Aurora clusters
    for cluster in data.get("rds_clusters", []):
        results.append(_pf(
            bool(cluster.get("StorageEncrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"rds cluster: {cluster.get('DBClusterIdentifier', 'unknown')}",
            check="Cluster encryption at rest", control="SC-28",
            pass_detail="Cluster storage encrypted",
            fail_detail="RDS/Aurora cluster storage not encrypted"))

    # EFS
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

    # DynamoDB
    for table in data.get("dynamodb_tables", []):
        sse = (table.get("SSEDescription") or {}).get("Status")
        results.append(_pf(
            sse == "ENABLED", sev="MEDIUM", cloud=cloud, category="storage",
            resource=f"dynamodb: {table.get('TableName', 'unknown')}",
            check="KMS-managed encryption", control="SC-28",
            pass_detail="KMS/CMK encryption enabled",
            fail_detail="Using AWS-owned key only — no KMS/CMK encryption"))

    # Redshift
    for cluster in data.get("redshift_clusters", []):
        results.append(_pf(
            bool(cluster.get("Encrypted")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"redshift: {cluster.get('ClusterIdentifier', 'unknown')}",
            check="Cluster encryption at rest", control="SC-28",
            pass_detail="Cluster encrypted",
            fail_detail="Redshift cluster not encrypted"))

    # Redshift SSL
    for ssl in data.get("redshift_ssl", []):
        require_ssl = ssl.get("require_ssl")
        use_fips = ssl.get("use_fips_ssl")
        resource = f"redshift: {ssl.get('ClusterIdentifier', 'unknown')}"
        if require_ssl is None and use_fips is None:
            results.append(_na(cloud, "storage", resource,
                               "Redshift requires FIPS SSL", "SC-8",
                               "Cluster parameters could not be read"))
        else:
            results.append(_pf(
                bool(require_ssl) and bool(use_fips), sev="HIGH", cloud=cloud, category="storage",
                resource=resource, check="Redshift requires FIPS SSL", control="SC-8",
                pass_detail="require_ssl and use_fips_ssl both true",
                fail_detail=f"require_ssl={require_ssl}, use_fips_ssl={use_fips} "
                            "(both must be true)"))

    # FSx
    for fs in data.get("fsx_file_systems", []):
        fsid = fs.get("FileSystemId", "unknown")
        results.append(_pf(
            bool(fs.get("KmsKeyId")), sev="HIGH", cloud=cloud, category="storage",
            resource=f"fsx: {fsid}",
            check="FSx file system encryption at rest", control="SC-28",
            pass_detail="FSx file system encrypted with KMS key",
            fail_detail="FSx file system has no KmsKeyId — not encrypted at rest"))

    # Cloud SQL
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

    # Azure SQL
    for srv in data.get("sql_servers", []):
        name = srv.get("name", "unknown")
        pna = _az_prop(srv, "publicNetworkAccess", "public_network_access")
        if pna is not None:
            results.append(_pf(
                str(pna).lower() == "disabled", sev="HIGH", cloud=cloud, category="storage",
                resource=f"sql server: {name}",
                check="SQL Server public network access disabled", control="SC-7",
                pass_detail="Public network access disabled",
                fail_detail="SQL Server allows public network access — restrict to private endpoints"))
        tls = _az_prop(srv, "minimalTlsVersion", "minimal_tls_version")
        if tls is not None:
            results.append(_pf(
                str(tls) >= "1.2", sev="MEDIUM", cloud=cloud, category="storage",
                resource=f"sql server: {name}",
                check="SQL Server minimum TLS 1.2", control="SC-8",
                pass_detail=f"Minimum TLS version is {tls}",
                fail_detail=f"Minimum TLS version is {tls} (must be >= 1.2)"))
        if srv.get("auditing_enabled") is not None:
            results.append(_pf(
                srv.get("auditing_enabled") is True, sev="MEDIUM", cloud=cloud, category="storage",
                resource=f"sql server: {name}",
                check="SQL Server auditing enabled", control="AU-2",
                pass_detail="Server blob auditing is enabled",
                fail_detail="SQL Server auditing is not enabled — database activity is not logged"))
        if srv.get("ad_admin_configured") is not None:
            results.append(_pf(
                srv.get("ad_admin_configured") is True, sev="LOW", cloud=cloud, category="storage",
                resource=f"sql server: {name}",
                check="SQL Server Entra (AD) admin configured", control="IA-2",
                pass_detail="A Microsoft Entra administrator is configured",
                fail_detail="No Entra (Azure AD) admin — SQL relies on local authentication only"))
        if srv.get("ad_only_auth") is not None:
            results.append(_pf(
                srv.get("ad_only_auth") is True, sev="MEDIUM", cloud=cloud, category="storage",
                resource=f"sql server: {name}",
                check="SQL Server Entra-only authentication", control="IA-2",
                pass_detail="SQL authentication is Entra-only",
                fail_detail="SQL local authentication is still enabled — disable SQL logins"))
        if srv.get("firewall_allow_all") is not None:
            results.append(_pf(
                srv.get("firewall_allow_all") is False, sev="HIGH", cloud=cloud, category="storage",
                resource=f"sql server: {name}",
                check="SQL Server firewall does not allow 0.0.0.0/0", control="SC-7",
                pass_detail="No 0.0.0.0-255.255.255.255 firewall rule",
                fail_detail="SQL firewall allows all public IPs (0.0.0.0-255.255.255.255)"))

    # Azure SQL databases
    for db in data.get("sql_databases", []):
        if "tde_enabled" not in db:
            continue
        dbname = f"{db.get('server', '')}/{db.get('name', 'unknown')}"
        tde = db.get("tde_enabled")
        if tde is None:
            results.append(_na(cloud, "storage", f"sql database: {dbname}",
                               "SQL Database TDE (encryption at rest)", "SC-28",
                               "TDE state could not be determined"))
        else:
            results.append(_pf(
                tde is True, sev="HIGH", cloud=cloud, category="storage",
                resource=f"sql database: {dbname}",
                check="SQL Database TDE (encryption at rest)", control="SC-28",
                pass_detail="Transparent Data Encryption is enabled",
                fail_detail="Transparent Data Encryption is disabled — database not encrypted at rest"))
        if db.get("pitr_days") is not None:
            days = db.get("pitr_days") or 0
            results.append(_pf(
                days >= 7, sev="MEDIUM", cloud=cloud, category="storage",
                resource=f"sql database: {dbname}",
                check="SQL Database point-in-time restore >= 7 days", control="CP-10",
                pass_detail=f"Short-term retention is {days} days",
                fail_detail=f"PITR retention is {days} days (minimum 7)"))

    # Azure storage accounts (CMK / diagnostics)
    for acct in data.get("storage_accounts", []):
        name = acct.get("name", "unknown")
        enc = acct.get("encryption") or {}
        key_source = enc.get("key_source")
        if key_source is not None:
            results.append(_pf(
                key_source == "Microsoft.Keyvault", sev="LOW", cloud=cloud, category="storage",
                resource=f"storage account: {name}",
                check="Storage account customer-managed key encryption", control="SC-12",
                pass_detail="Encryption uses a customer-managed Key Vault key",
                fail_detail="Encryption uses Microsoft-managed keys — CMK not configured"))
        if enc.get("require_infrastructure_encryption") is not None:
            results.append(_pf(
                enc.get("require_infrastructure_encryption") is True, sev="LOW", cloud=cloud,
                category="storage", resource=f"storage account: {name}",
                check="Storage account infrastructure encryption", control="SC-28",
                pass_detail="Infrastructure (double) encryption enabled",
                fail_detail="Infrastructure encryption not enabled — single layer of encryption at rest"))
        if acct.get("allow_shared_key_access") is not None:
            results.append(_pf(
                acct.get("allow_shared_key_access") is False, sev="MEDIUM", cloud=cloud,
                category="storage", resource=f"storage account: {name}",
                check="Storage account shared-key access disabled", control="AC-3",
                pass_detail="Shared-key (account key) access disabled — Entra auth only",
                fail_detail="Shared-key access allowed — prefer Microsoft Entra authorization"))
        if acct.get("versioning_enabled") is not None:
            results.append(_pf(
                acct.get("versioning_enabled") is True, sev="LOW", cloud=cloud, category="storage",
                resource=f"storage account: {name}",
                check="Storage account blob versioning enabled", control="CP-9",
                pass_detail="Blob versioning enabled",
                fail_detail="Blob versioning not enabled — overwritten objects are unrecoverable"))
        if acct.get("diagnostic_logging") is not None:
            results.append(_pf(
                acct.get("diagnostic_logging") is True, sev="MEDIUM", cloud=cloud, category="storage",
                resource=f"storage account: {name}",
                check="Storage account diagnostic logging enabled", control="AU-9",
                pass_detail="Diagnostic settings deliver storage logs to a destination",
                fail_detail="No storage diagnostic logging — read/write/delete is not retained"))

    # Azure managed disks (CMK)
    # Azure managed disks (CMK)
    for disk in data.get("managed_disks", []):
        enc = disk.get("encryption_type")
        if enc is not None:
            results.append(_pf(
                enc == "EncryptionAtRestWithCustomerKey", sev="LOW", cloud=cloud, category="storage",
                resource=f"managed disk: {disk.get('name', 'unknown')}",
                check="Managed disk customer-managed key encryption", control="SC-12",
                pass_detail="Disk encrypted with a customer-managed key",
                fail_detail="Disk encrypted with a platform-managed key — CMK not configured"))

    # Azure PostgreSQL Flexible Server
    for srv in data.get("postgres_flexible_servers", []):
        pna = str(srv.get("public_network_access") or "").lower()
        results.append(_pf(
            pna in ("disabled", "false"), sev="HIGH", cloud=cloud, category="storage",
            resource=f"postgres flexible: {srv.get('name', 'unknown')}",
            check="Flexible server public network access disabled", control="SC-7",
            pass_detail="Public network access disabled",
            fail_detail="Flexible server allows public network access"))

    # Azure MySQL Flexible Server
    for srv in data.get("mysql_flexible_servers", []):
        pna = str(srv.get("public_network_access") or "").lower()
        results.append(_pf(
            pna in ("disabled", "false"), sev="HIGH", cloud=cloud, category="storage",
            resource=f"mysql flexible: {srv.get('name', 'unknown')}",
            check="Flexible server public network access disabled", control="SC-7",
            pass_detail="Public network access disabled",
            fail_detail="Flexible server allows public network access"))

    # GCP GCS
    for bucket in data.get("gcs_buckets", []):
        bindings = bucket.get("iam_bindings")
        if bindings is None:
            continue
        public = any(_members_public(b.get("members")) for b in bindings)
        results.append(_pf(
            not public, sev="HIGH", cloud=cloud, category="storage",
            resource=f"gcs: {bucket.get('name', 'unknown')}",
            check="GCS bucket not public via IAM", control="AC-3",
            pass_detail="No allUsers/allAuthenticatedUsers in bucket IAM",
            fail_detail="Bucket IAM grants access to allUsers/allAuthenticatedUsers — public bucket"))

    for bucket in data.get("gcs_buckets", []):
        if "default_kms_key" not in bucket:
            continue
        results.append(_pf(
            bool(bucket.get("default_kms_key")), sev="LOW", cloud=cloud, category="storage",
            resource=f"gcs: {bucket.get('name', 'unknown')}",
            check="GCS bucket CMEK encryption", control="SC-12",
            pass_detail="Bucket has a customer-managed default KMS key",
            fail_detail="Bucket uses Google-managed encryption — CMEK not configured"))

    return results


def check_compute(data: dict, cloud: str) -> list:
    results = []

    # EC2 instances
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

    # AMIs
    for ami in data.get("amis", []):
        results.append(_pf(
            not ami.get("Public"), sev="HIGH", cloud=cloud, category="compute",
            resource=f"ami: {ami.get('Name', ami.get('ImageId', 'unknown'))}",
            check="AMI not publicly shared", control="AC-3",
            pass_detail="AMI is private",
            fail_detail="AMI is publicly shared"))

    # GCE instances (default SA)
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

    # EKS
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

    # GKE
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

    # AKS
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
        if cluster.get("azure_monitor") is not None or cluster.get("oms_agent") is not None:
            results.append(_pf(
                bool(cluster.get("azure_monitor") or cluster.get("oms_agent")),
                sev="MEDIUM", cloud=cloud, category="compute", resource=resource,
                check="Control plane audit logging", control="AU-2",
                pass_detail="Azure Monitor / OMS agent enabled on the cluster",
                fail_detail="AKS control plane / container logs are not sent to Azure Monitor"))
        if cluster.get("workload_identity") is not None or cluster.get("oidc_issuer") is not None:
            results.append(_pf(
                bool(cluster.get("workload_identity") or cluster.get("oidc_issuer")),
                sev="MEDIUM", cloud=cloud, category="compute", resource=resource,
                check="Workload Identity enabled", control="AC-6",
                pass_detail="Workload Identity / OIDC issuer enabled",
                fail_detail="Workload Identity is not enabled — pods may use node credentials"))
        if cluster.get("etcd_kms") is not None:
            results.append(_pf(
                bool(cluster.get("etcd_kms")), sev="MEDIUM", cloud=cloud,
                category="compute", resource=resource,
                check="Secrets envelope encryption (KMS)", control="SC-28",
                pass_detail="etcd secrets encrypted with Key Vault KMS",
                fail_detail="Kubernetes secrets not envelope-encrypted with Key Vault"))
        if cluster.get("azure_policy") is not None:
            results.append(_pf(
                bool(cluster.get("azure_policy")), sev="LOW", cloud=cloud,
                category="compute", resource=resource,
                check="AKS Azure Policy addon enabled", control="CM-6",
                pass_detail="Azure Policy addon enabled on the cluster",
                fail_detail="Azure Policy addon not enabled — cluster config is not gated"))

    # Lambda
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

    # GCE disks
    for disk in data.get("compute_disks", []):
        results.append(_pf(
            bool(disk.get("kms_key")), sev="LOW", cloud=cloud, category="compute",
            resource=f"disk: {disk.get('name', 'unknown')}",
            check="Customer-managed disk encryption", control="SC-12",
            pass_detail="CMEK configured",
            fail_detail="Google-managed key only — no CMEK"))

    # GCE instances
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

    # Azure VMs
    for vm in data.get("virtual_machines", []):
        results.append(_pf(
            bool(vm.get("identity")), sev="LOW", cloud=cloud, category="compute",
            resource=f"vm: {vm.get('name', 'unknown')}",
            check="Managed identity assigned", control="AC-6",
            pass_detail="Managed identity assigned",
            fail_detail="No managed identity — credentials risk"))

        if vm.get("security_type") is not None or vm.get("secure_boot") or vm.get("vtpm"):
            trusted = (
                str(vm.get("security_type") or "").lower() == "trustedlaunch"
                and vm.get("secure_boot") and vm.get("vtpm")
            )
            results.append(_pf(
                trusted, sev="MEDIUM", cloud=cloud, category="compute",
                resource=f"vm: {vm.get('name', 'unknown')}",
                check="Trusted Launch enabled", control="SI-7",
                pass_detail="Trusted Launch with secure boot and vTPM",
                fail_detail="Trusted Launch / secure boot / vTPM not fully enabled"))
        if vm.get("patch_mode") is not None:
            mode = str(vm.get("patch_mode") or "")
            results.append(_pf(
                mode in ("AutomaticByPlatform", "AutomaticByOS"),
                sev="MEDIUM", cloud=cloud, category="compute",
                resource=f"vm: {vm.get('name', 'unknown')}",
                check="VM automatic patching enabled", control="SI-2",
                pass_detail=f"Patch mode is {mode}",
                fail_detail=f"Patch mode is {mode or 'unset'} — enable AutomaticByPlatform"))

    # Load balancers
    for lb in data.get("load_balancers", []):
        name = lb.get("LoadBalancerName", "unknown")
        resource = f"elb: {name}"
        attrs = lb.get("Attributes") or {}

        if "access_logs.s3.enabled" in attrs:
            results.append(_pf(
                attrs.get("access_logs.s3.enabled") == "true", sev="MEDIUM",
                cloud=cloud, category="compute", resource=resource,
                check="Load balancer access logging enabled", control="AU-2",
                pass_detail="access_logs.s3.enabled is true",
                fail_detail="Load balancer access logging (access_logs.s3.enabled) is disabled"))

        weak = _weak_tls_listener(lb.get("Listeners", []))
        https_listeners = [l for l in lb.get("Listeners", []) if l.get("Protocol") == "HTTPS"]
        if https_listeners:
            results.append(_pf(
                weak is None, sev="HIGH", cloud=cloud, category="compute",
                resource=resource,
                check="HTTPS listener enforces TLS 1.2+ (FIPS policy)", control="SC-8",
                pass_detail="All HTTPS listeners use TLS 1.2+ security policies",
                fail_detail=f"HTTPS listener uses weak security policy {weak} "
                            "(allows TLS 1.0/1.1)"))

    # Azure VMs (availability zones)
    for vm in data.get("virtual_machines", []):
        results.append(_pf(
            bool(vm.get("zones")), sev="LOW", cloud=cloud, category="compute",
            resource=f"vm: {vm.get('name', 'unknown')}",
            check="VM deployed across availability zones", control="CP-6",
            pass_detail=f"VM pinned to zone(s) {vm.get('zones')}",
            fail_detail="VM not zone-pinned — no availability-zone resilience"))

    # AKS API authorized ranges
    for cluster in data.get("aks_clusters", []):
        name = cluster.get("name", "unknown")
        api_profile = cluster.get("api_server_access_profile") or {}
        if "authorized_ip_ranges" in api_profile:
            results.append(_pf(
                bool(api_profile.get("authorized_ip_ranges")), sev="MEDIUM", cloud=cloud,
                category="compute", resource=f"aks: {name}",
                check="AKS API server authorized IP ranges", control="SC-7",
                pass_detail="API server restricted to authorized IP ranges",
                fail_detail="No authorized IP ranges on the AKS API server"))
    # Azure VM scale sets
    for vmss in data.get("vm_scale_sets", []):
        if "zones" not in vmss:
            continue
        results.append(_pf(
            bool(vmss.get("zones")), sev="LOW", cloud=cloud, category="compute",
            resource=f"vmss: {vmss.get('name', 'unknown')}",
            check="Scale set spans availability zones", control="CP-6",
            pass_detail=f"Scale set spans zone(s) {vmss.get('zones')}",
            fail_detail="Scale set not zone-redundant — no availability-zone resilience"))

    # GCP GKE depth
    for cluster in data.get("gke_clusters", []):
        name = cluster.get("name", "unknown")
        resource = f"gke: {name}"
        man = cluster.get("master_authorized_networks_config") or {}
        if "enabled" in man:
            results.append(_pf(
                bool(man.get("enabled")), sev="MEDIUM", cloud=cloud, category="compute",
                resource=resource, check="GKE master authorized networks enabled", control="SC-7",
                pass_detail="Master authorized networks enabled",
                fail_detail="Master authorized networks not enabled — API server broadly reachable"))
        channel = cluster.get("release_channel")
        if channel is not None:
            results.append(_pf(
                channel not in ("UNSPECIFIED", None), sev="LOW", cloud=cloud, category="compute",
                resource=resource, check="GKE enrolled in a release channel", control="SI-2",
                pass_detail=f"Release channel: {channel}",
                fail_detail="Cluster not on a release channel — no automatic security upgrades"))
        db_enc = cluster.get("database_encryption")
        if db_enc is not None:
            results.append(_pf(
                str(db_enc).upper() == "ENCRYPTED", sev="MEDIUM", cloud=cloud, category="compute",
                resource=resource, check="GKE application-layer secrets encryption", control="SC-28",
                pass_detail="Secrets encrypted with a KMS key (database encryption ENCRYPTED)",
                fail_detail="Application-layer secrets encryption not enabled on the cluster"))

    # GCP GCE depth
    for inst in data.get("gce_instances", []):
        name = inst.get("name", "unknown")
        shielded = inst.get("shielded_instance_config") or {}
        if shielded.get("enable_integrity_monitoring") is not None:
            results.append(_pf(
                shielded.get("enable_integrity_monitoring") is True, sev="MEDIUM", cloud=cloud,
                category="compute", resource=f"gce: {name}",
                check="Integrity monitoring enabled", control="SI-7",
                pass_detail="Shielded VM integrity monitoring enabled",
                fail_detail="Integrity monitoring not enabled on the instance"))
        scopes = [s for sa in inst.get("service_accounts", []) for s in sa.get("scopes", [])]
        if scopes:
            broad = any("cloud-platform" in s for s in scopes)
            results.append(_pf(
                not broad, sev="MEDIUM", cloud=cloud, category="compute",
                resource=f"gce: {name}",
                check="Instance not using full cloud-platform scope", control="AC-6",
                pass_detail="Instance service account uses scoped access",
                fail_detail="Instance service account has full cloud-platform scope — over-broad"))
        meta = inst.get("metadata_items") or {}
        if "serial-port-enable" in meta:
            results.append(_pf(
                str(meta.get("serial-port-enable")).lower() in ("false", "0", ""), sev="MEDIUM",
                cloud=cloud, category="compute", resource=f"gce: {name}",
                check="Serial port access disabled", control="AC-17",
                pass_detail="Interactive serial port access disabled",
                fail_detail="Serial port access enabled — allows connection bypassing firewall controls"))

    for disk in data.get("compute_disks", []):
        if "kms_key" not in disk:
            continue
        results.append(_pf(
            bool(disk.get("kms_key")), sev="LOW", cloud=cloud, category="compute",
            resource=f"disk: {disk.get('name', 'unknown')}",
            check="Compute disk CMEK encryption", control="SC-12",
            pass_detail="Disk encrypted with a customer-managed key",
            fail_detail="Disk uses Google-managed encryption — CMEK not configured"))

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

    # GCP logging
    for sink in data.get("log_sinks", []):
        results.append(_pf(
            not sink.get("disabled"), sev="HIGH", cloud=cloud, category="logging",
            resource=f"log sink: {sink.get('name', 'unknown')}",
            check="Log sink enabled", control="AU-2",
            pass_detail="Log sink enabled",
            fail_detail="Log sink is disabled"))

    # GCP log buckets
    for bucket in data.get("log_buckets", []):
        retention = bucket.get("retention_days", 365)
        results.append(_pf(
            retention >= 365, sev="MEDIUM", cloud=cloud, category="logging",
            resource=f"log bucket: {bucket.get('name', 'unknown')}",
            check="Log retention >= 1 year", control="AU-11",
            pass_detail=f"Retention is {retention} days",
            fail_detail=f"Log retention is {retention} days — minimum 365 recommended"))

    if _is_azure(cloud):
        # Azure Monitor diagnostics
        results.append(_pf(
            bool(data.get("diagnostic_settings")),
            sev="MEDIUM", cloud=cloud, category="logging",
            resource="azure monitor", check="Subscription diagnostic logging", control="AU-2",
            pass_detail="Subscription diagnostic settings configured",
            fail_detail="No subscription diagnostic settings configured"))

    # Azure Log Analytics
    for ws in data.get("log_analytics_workspaces", []):
        days = ws.get("retention_days")
        if days is None:
            continue
        results.append(_pf(
            days >= 365 or days == 0, sev="MEDIUM", cloud=cloud, category="logging",
            resource=f"log analytics: {ws.get('name', 'unknown')}",
            check="Log Analytics retention >= 1 year", control="AU-11",
            pass_detail=f"Retention is {days} days",
            fail_detail=f"Log Analytics retention is {days} days — FedRAMP requires 1 year minimum"))

    # Azure Policy
    if "policy_assignments" in data:
        assignments = data.get("policy_assignments") or []
        results.append(_pf(
            len(assignments) > 0, sev="HIGH", cloud=cloud, category="logging",
            resource="subscription: Azure Policy",
            check="Azure Policy assignments configured", control="CM-2",
            pass_detail=f"{len(assignments)} policy assignment(s)",
            fail_detail="No Azure Policy assignments — configuration baseline is not enforced"))

    if "policy_compliance" in data:
        n = (data.get("policy_compliance") or {}).get("non_compliant")
        if n is not None:
            results.append(_pf(
                n == 0, sev="MEDIUM", cloud=cloud, category="logging",
                resource="subscription: Azure Policy compliance",
                check="Azure Policy resources compliant", control="CM-6",
                pass_detail="No non-compliant resources",
                fail_detail=f"{n} resource(s) non-compliant with assigned Azure Policy"))

    # Azure diagnostic settings
    for ds in data.get("diagnostic_settings", []):
        dname = ds.get("name", "unknown")
        has_dest = bool(ds.get("workspace_id") or ds.get("storage_account_id")
                        or ds.get("event_hub_name"))
        results.append(_pf(
            has_dest, sev="MEDIUM", cloud=cloud, category="logging",
            resource=f"diagnostic setting: {dname}",
            check="Diagnostic setting has a log destination", control="AU-6",
            pass_detail="Delivers to a workspace / storage / event hub",
            fail_detail="Diagnostic setting has no destination — logs are not retained anywhere"))

        cats = ds.get("logs") or []
        if cats:
            enabled_cats = set()
            for c in cats:
                if not c.get("enabled"):
                    continue
                enabled_cats.add(str(c.get("category") or "").lower())
                enabled_cats.add(str(c.get("category_group") or "").lower())
            required = {"administrative", "security"}
            covered = required.issubset(enabled_cats) or "alllogs" in enabled_cats or "audit" in enabled_cats
            results.append(_pf(
                covered, sev="MEDIUM", cloud=cloud, category="logging",
                resource=f"diagnostic setting: {dname}",
                check="Administrative and Security logs enabled", control="AU-2",
                pass_detail="Administrative and Security log categories enabled",
                fail_detail="Administrative/Security log categories not both enabled — audit gaps"))

    # GCP log-based metrics
    if "log_metrics" in data:
        results.append(_pf(
            len(data.get("log_metrics") or []) > 0, sev="LOW", cloud=cloud, category="logging",
            resource="project: log-based metrics",
            check="Audit log metric filters configured", control="AU-6",
            pass_detail=f"{len(data.get('log_metrics') or [])} log-based metric(s) configured",
            fail_detail="No log-based metrics — no alerting on audit events (e.g. IAM changes)"))

    return results


def check_encryption(data: dict, cloud: str) -> list:
    results = []

    if cloud in ("AWS", "Azure", "AZURE"):
        # KMS keys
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

    # Key Vaults (soft delete / purge)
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

    # GCP KMS
    if cloud == "GCP":
        for key in data.get("kms_keys", []):
            results.append(_pf(
                bool(key.get("rotation_period")), sev="MEDIUM", cloud=cloud, category="encryption",
                resource=f"kms key: {key.get('name', 'unknown')}",
                check="Automatic key rotation enabled", control="SC-12",
                pass_detail="Rotation period configured",
                fail_detail="No automatic rotation period configured"))

    # ACM certificates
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

    # Secrets Manager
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

    # Azure Key Vault
    for kv in data.get("key_vaults", []):
        name = kv.get("name", "unknown")
        default_action = (kv.get("network_acls") or {}).get("default_action")
        if default_action is not None:
            results.append(_pf(
                str(default_action).lower() == "deny", sev="MEDIUM", cloud=cloud,
                category="encryption", resource=f"key vault: {name}",
                check="Key Vault network default-deny", control="SC-7",
                pass_detail="Network ACL default action is Deny",
                fail_detail="Key Vault network default action allows all networks"))
        if kv.get("rbac_authorization") is not None:
            results.append(_pf(
                kv.get("rbac_authorization") is True, sev="LOW", cloud=cloud,
                category="encryption", resource=f"key vault: {name}",
                check="Key Vault RBAC authorization enabled", control="AC-3",
                pass_detail="Vault uses Azure RBAC authorization",
                fail_detail="Vault uses legacy access policies — prefer Azure RBAC authorization"))
        if kv.get("diagnostic_logging") is not None:
            results.append(_pf(
                kv.get("diagnostic_logging") is True, sev="MEDIUM", cloud=cloud,
                category="encryption", resource=f"key vault: {name}",
                check="Key Vault diagnostic logging enabled", control="AU-9",
                pass_detail="Audit events deliver to a log destination",
                fail_detail="Key Vault has no diagnostic logging — key use is not audited"))
        for key in kv.get("keys") or []:
            if key.get("rotation_enabled") is None:
                continue
            results.append(_pf(
                key.get("rotation_enabled") is True, sev="MEDIUM", cloud=cloud,
                category="encryption",
                resource=f"key vault key: {name}/{key.get('name', 'key')}",
                check="Automatic key rotation enabled", control="SC-12",
                pass_detail="Rotation policy configured",
                fail_detail="No key rotation policy"))

    if "managed_hsms" in data or any(
            str((v.get("sku") or "")).lower() == "premium" for v in data.get("key_vaults") or []):
        hsm = data.get("managed_hsms") or []
        premium = [v for v in data.get("key_vaults") or [] if str(v.get("sku") or "").lower() == "premium"]
        results.append(_pf(
            len(hsm) > 0 or len(premium) > 0, sev="LOW", cloud=cloud, category="encryption",
            resource="subscription: HSM-backed keys",
            check="HSM-backed key protection available", control="SC-13",
            pass_detail="Premium Key Vault or managed HSM present",
            fail_detail="No Premium Key Vault or managed HSM — FIPS 140 HSM protection not evidenced"))

    # GCP KMS
    for key in data.get("kms_keys", []):
        name = (key.get("name") or "unknown").split("/")[-1]
        if key.get("purpose") not in (None, "ENCRYPT_DECRYPT"):
            continue
        period = key.get("rotation_period")
        if period is not None:
            days = _duration_days(period)
            results.append(_pf(
                0 < days <= 90, sev="MEDIUM", cloud=cloud, category="encryption",
                resource=f"kms key: {name}",
                check="KMS key rotation within 90 days", control="SC-12",
                pass_detail=f"Rotation period is {round(days)} days",
                fail_detail=f"Rotation period is {round(days) if days>0 else 'unset'} days (>90 or not set)"))
        else:
            results.append(_pf(
                False, sev="MEDIUM", cloud=cloud, category="encryption",
                resource=f"kms key: {name}",
                check="KMS key rotation within 90 days", control="SC-12",
                pass_detail="",
                fail_detail="No automatic rotation period set on the key"))

        if key.get("primary_state") is not None:
            results.append(_pf(
                key.get("primary_state") == "ENABLED", sev="MEDIUM", cloud=cloud,
                category="encryption", resource=f"kms key: {name}",
                check="Key is enabled", control="SC-12",
                pass_detail="Primary key version is enabled",
                fail_detail=f"Primary key version state is {key.get('primary_state')} (not ENABLED)"))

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

    if _is_azure(cloud):
        # Azure Monitor alerts / Defender plans
        results.append(_pf(
            bool(data.get("metric_alerts")) or bool(data.get("activity_log_alerts")),
            sev="MEDIUM", cloud=cloud, category="monitoring",
            resource="azure monitor", check="Monitoring alerts configured", control="SI-4(2)",
            pass_detail="Metric / activity-log alerts configured",
            fail_detail="No metric or activity-log alerts configured"))
        for p in data.get("defender_pricings", []):
            tier = _az_prop(p, "pricingTier", "pricing_tier")
            results.append(_pf(
                str(tier) == "Standard", sev="MEDIUM", cloud=cloud,
                category="monitoring", resource=f"defender plan: {p.get('name', 'plan')}",
                check="Defender plan on Standard tier", control="RA-5",
                pass_detail="Standard tier enabled",
                fail_detail="Defender plan on Free tier — enable Standard"))

    # Azure monitoring
    if "security_auto_provisioning" in data:
        settings = data.get("security_auto_provisioning") or []
        on = any(str(_az_prop(s, "autoProvision", "auto_provision")).lower() == "on"
                 for s in settings)
        results.append(_pf(
            on, sev="MEDIUM", cloud=cloud, category="monitoring",
            resource="subscription: Defender auto-provisioning",
            check="Defender agent auto-provisioning enabled", control="CA-7",
            pass_detail="Defender monitoring agent auto-provisioning is On",
            fail_detail="Defender auto-provisioning is Off — new resources may lack the monitoring agent"))

    if "metric_alerts" in data:
        enabled = [a for a in data.get("metric_alerts") or [] if a.get("enabled")]
        results.append(_pf(
            len(enabled) > 0, sev="LOW", cloud=cloud, category="monitoring",
            resource="subscription: metric alerts",
            check="Metric alert rules enabled", control="SI-4",
            pass_detail=f"{len(enabled)} enabled metric alert rule(s)",
            fail_detail="No enabled metric alert rules configured"))

    if "activity_log_alerts" in data:
        active = [a for a in data.get("activity_log_alerts") or [] if a.get("enabled")]
        results.append(_pf(
            len(active) > 0, sev="MEDIUM", cloud=cloud, category="monitoring",
            resource="subscription: activity log alerts",
            check="Activity log alerts configured", control="SI-4",
            pass_detail=f"{len(active)} enabled activity-log alert(s)",
            fail_detail="No enabled activity-log alerts — administrative changes are not alerted on"))

    if "action_groups" in data:
        groups = data.get("action_groups") or []
        with_receiver = [g for g in groups if (g.get("email_receivers") or 0)
                         + (g.get("sms_receivers") or 0) + (g.get("webhook_receivers") or 0) > 0]
        results.append(_pf(
            bool(groups) and len(with_receiver) > 0, sev="MEDIUM", cloud=cloud, category="monitoring",
            resource="subscription: action groups",
            check="Alert action group has a notification receiver", control="IR-6",
            pass_detail=f"{len(with_receiver)} action group(s) with a notification receiver",
            fail_detail="No action group with a notification receiver — alerts would not reach anyone"))

    if "activity_log_alerts" in data:
        blob = " ".join(
            " ".join(a.get("operations") or [])
            for a in (data.get("activity_log_alerts") or []) if a.get("enabled")
        ).lower()
        for label, needle in [
            ("Policy assignment change alert", "policyassignments"),
            ("NSG change alert", "networksecuritygroups"),
            ("Role assignment change alert", "roleassignments"),
        ]:
            results.append(_pf(
                needle in blob, sev="MEDIUM", cloud=cloud, category="monitoring",
                resource="subscription: activity log alerts",
                check=label, control="AU-6",
                pass_detail=f"Activity log alert covers {needle}",
                fail_detail=f"No activity log alert on {needle} writes"))

    if "security_contacts" in data:
        contacts = data.get("security_contacts") or []
        with_email = [c for c in contacts if (c.get("emails") or 0) > 0]
        results.append(_pf(
            len(with_email) > 0, sev="MEDIUM", cloud=cloud, category="monitoring",
            resource="subscription: security contacts",
            check="Defender security contact configured", control="IR-5",
            pass_detail="Security contact email is configured",
            fail_detail="No Defender security contact — high-severity alerts may not be delivered"))

    # GCP monitoring
    if "alert_policies" in data:
        policies = data.get("alert_policies") or []
        wired = [p for p in policies if p.get("notification_channels")]
        results.append(_pf(
            bool(policies) and len(wired) == len(policies), sev="MEDIUM", cloud=cloud,
            category="monitoring", resource="project: alert policies",
            check="Alert policies have notification channels", control="IR-6",
            pass_detail=f"{len(wired)}/{len(policies)} alert policies route to a channel",
            fail_detail="One or more alert policies have no notification channel — alerts reach no one"))

    if "notification_channels" in data:
        channels = data.get("notification_channels") or []
        enabled = [c for c in channels if c.get("enabled")]
        verified = [c for c in enabled if str(c.get("verification_status", "")).upper() == "VERIFIED"]
        results.append(_pf(
            bool(enabled) and len(verified) == len(enabled), sev="LOW", cloud=cloud,
            category="monitoring", resource="project: notification channels",
            check="Notification channels verified", control="IR-6",
            pass_detail=f"{len(verified)}/{len(enabled)} enabled channels are verified",
            fail_detail="One or more enabled notification channels are unverified — alerts may not deliver"))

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

    if "sub_assessments" in data:
        subs = data.get("sub_assessments") or []
        highs = []
        for s in subs:
            props = s.get("properties", s)
            sev = str(props.get("status", {}).get("severity")
                      or props.get("severity") or "").upper()
            status = str(props.get("status", {}).get("code") or "").lower()
            if sev in ("HIGH", "CRITICAL") and status != "healthy":
                highs.append((s.get("name", "unknown"), sev,
                              props.get("display_name") or props.get("displayName") or "sub-assessment"))
        if highs:
            for name, sev, label in highs[:25]:
                results.append(_mk("FAIL", sev, cloud, "vulnerability",
                                   f"sub-assessment: {str(name).split('/')[-1]}",
                                   "No high/critical Defender vulnerabilities", "RA-5(2)", label))
        else:
            results.append(_mk("PASS", None, cloud, "vulnerability", "defender sub-assessments",
                               "No high/critical Defender vulnerabilities", "RA-5(2)",
                               "No high/critical Defender vulnerability sub-assessments"))

    # ECR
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

    # Azure Container Registry
    for reg in data.get("container_registries", []):
        rname = reg.get("name", "unknown")
        results.append(_pf(
            not reg.get("admin_user_enabled"), sev="HIGH", cloud=cloud, category="vulnerability",
            resource=f"acr: {rname}",
            check="Container registry admin user disabled", control="AC-6",
            pass_detail="Admin user disabled — Entra auth only",
            fail_detail="ACR admin user is enabled — shared admin credentials"))
        pna = str(reg.get("public_network_access") or "").lower()
        if pna:
            results.append(_pf(
                pna == "disabled", sev="MEDIUM", cloud=cloud, category="vulnerability",
                resource=f"acr: {rname}",
                check="Container registry public network access disabled", control="SC-7",
                pass_detail="Public network access disabled",
                fail_detail="ACR allows public network access"))
        if reg.get("anonymous_pull_enabled") is not None:
            results.append(_pf(
                not reg.get("anonymous_pull_enabled"), sev="HIGH", cloud=cloud,
                category="vulnerability", resource=f"acr: {rname}",
                check="Container registry anonymous pull disabled", control="AC-3",
                pass_detail="Anonymous pull disabled",
                fail_detail="ACR allows anonymous pull"))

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

    # GCP SCC misconfiguration findings
    if "misconfiguration_findings" in data:
        findings = data.get("misconfiguration_findings") or []
        highs = [f for f in findings if str(f.get("severity", "")).upper() in ("HIGH", "CRITICAL")]
        if highs:
            for f in highs[:25]:
                results.append(_mk(
                    "FAIL", "HIGH" if str(f.get("severity")).upper() == "HIGH" else "CRITICAL",
                    cloud, "vulnerability",
                    f"scc: {(f.get('resource_name') or f.get('name') or 'unknown').split('/')[-1]}",
                    "No active high/critical SCC misconfigurations", "CM-6",
                    f.get("category") or "SCC misconfiguration finding"))
        else:
            results.append(_mk(
                "PASS", None, cloud, "vulnerability", "scc misconfigurations",
                "No active high/critical SCC misconfigurations", "CM-6",
                "No active high/critical misconfiguration findings"))

    return results


def check_backup(data: dict, cloud: str) -> list:
    results = []

    if cloud == "AWS":
        # RDS automated backups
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

    # Azure Backup
    if _is_azure(cloud):
        has = bool(data.get("recovery_services_vaults")) or bool(data.get("backup_policies"))
        results.append(_pf(
            has, sev="MEDIUM", cloud=cloud, category="backup",
            resource="azure backup", check="Backup configured", control="CP-9",
            pass_detail="Recovery Services vault / policies present",
            fail_detail="No Recovery Services vault or backup policies"))

    # Azure Recovery Services vaults
    for vault in data.get("recovery_services_vaults", []):
        if vault.get("soft_delete_enabled") is None:
            continue
        results.append(_pf(
            vault.get("soft_delete_enabled") is True, sev="MEDIUM", cloud=cloud, category="backup",
            resource=f"recovery vault: {vault.get('name', 'unknown')}",
            check="Backup vault soft delete enabled", control="CP-9",
            pass_detail="Soft delete enabled — deleted backups are recoverable",
            fail_detail="Soft delete disabled — deleted backups are unrecoverable (ransomware risk)"))

    # Azure backup protected items
    if "backup_protected_items" in data:
        items = data.get("backup_protected_items") or []
        results.append(_pf(
            len(items) > 0, sev="MEDIUM", cloud=cloud, category="backup",
            resource="azure backup: protected items",
            check="Resources are actively protected by backup", control="CP-9",
            pass_detail=f"{len(items)} item(s) actively protected by backup",
            fail_detail="No resources are registered as protected — vault exists but nothing is backed up"))

    # GCP Cloud SQL backup
    for inst in data.get("cloud_sql_backup_configs", []):
        name = inst.get("name", "unknown")
        if inst.get("backup_enabled") is not None:
            results.append(_pf(
                inst.get("backup_enabled") is True, sev="HIGH", cloud=cloud, category="backup",
                resource=f"cloud sql: {name}",
                check="Automated backups enabled", control="CP-9",
                pass_detail="Automated backups enabled",
                fail_detail="Cloud SQL automated backups are not enabled"))
        if inst.get("point_in_time_recovery") is not None:
            results.append(_pf(
                inst.get("point_in_time_recovery") is True, sev="MEDIUM", cloud=cloud,
                category="backup", resource=f"cloud sql: {name}",
                check="Point-in-time recovery enabled", control="CP-10",
                pass_detail="Point-in-time recovery enabled",
                fail_detail="Cloud SQL point-in-time recovery is not enabled"))

    # GCP disk snapshot schedules
    if "disk_snapshots" in data or "snapshot_schedules" in data:
        schedules = data.get("snapshot_schedules") or []
        results.append(_pf(
            len(schedules) > 0, sev="LOW", cloud=cloud, category="backup",
            resource="project: snapshot schedules",
            check="Disk snapshot schedule configured", control="CP-9",
            pass_detail=f"{len(schedules)} snapshot schedule policy(ies) configured",
            fail_detail="No snapshot schedule policies — disks are not backed up on a schedule"))

    return results


def check_cross(data: dict, cloud: str) -> list:
    """Relationship checks that span categories (merged per-cloud evidence)."""
    results = []

    has_waf = bool(data.get("waf_web_acls"))
    # Internet-facing LB + WAF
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

    # Public instance + open security group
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

    # Azure private endpoint coverage
    endpoints = data.get("private_endpoints") or []
    if endpoints and any(e.get("targets") for e in endpoints):
        for acct in data.get("storage_accounts", []):
            default = str((acct.get("network_rule_set") or {}).get("default_action") or "").lower()
            if default != "allow":
                continue
            results.append(_pf(
                _pe_covers(acct.get("id") or acct.get("name"), endpoints),
                sev="MEDIUM", cloud=cloud, category="storage",
                resource=f"storage account: {acct.get('name', 'unknown')}",
                check="Public storage account has a private endpoint", control="SC-7",
                pass_detail="Private endpoint targets this storage account",
                fail_detail="Network default-allow and no private endpoint"))
        for srv in data.get("sql_servers", []):
            if str(srv.get("public_network_access") or "").lower() == "disabled":
                continue
            results.append(_pf(
                _pe_covers(srv.get("id") or srv.get("name"), endpoints),
                sev="MEDIUM", cloud=cloud, category="storage",
                resource=f"sql server: {srv.get('name', 'unknown')}",
                check="Public SQL server has a private endpoint", control="SC-7",
                pass_detail="Private endpoint targets this SQL server",
                fail_detail="Public network access enabled and no private endpoint"))
        for kv in data.get("key_vaults", []):
            default = str((kv.get("network_acls") or {}).get("default_action") or "").lower()
            if default != "allow":
                continue
            results.append(_pf(
                _pe_covers(kv.get("id") or kv.get("name"), endpoints),
                sev="MEDIUM", cloud=cloud, category="encryption",
                resource=f"key vault: {kv.get('name', 'unknown')}",
                check="Open Key Vault has a private endpoint", control="SC-7",
                pass_detail="Private endpoint targets this Key Vault",
                fail_detail="Network default-allow and no private endpoint"))

    # Azure VM backup protection
    protected = data.get("backup_protected_items")
    if protected is not None:
        needles = " ".join(
            str(p.get("source_resource_id") or p.get("name") or "").lower()
            for p in protected
        )
        for vm in data.get("virtual_machines") or []:
            vid = str(vm.get("id") or vm.get("name") or "").lower()
            covered = bool(vid) and (vm.get("name", "").lower() in needles or vid in needles)
            results.append(_pf(
                covered, sev="MEDIUM", cloud=cloud, category="backup",
                resource=f"vm: {vm.get('name', 'unknown')}",
                check="VM is a backup protected item", control="CP-9",
                pass_detail="VM is registered in Recovery Services",
                fail_detail="VM is not a backup protected item"))

    return results


APPROVED_SSH_CIPHERS = {
    "aes256-gcm@openssh.com", "aes128-gcm@openssh.com",
    "aes256-ctr", "aes192-ctr", "aes128-ctr",
}
APPROVED_SSH_MACS = {
    "hmac-sha2-512", "hmac-sha2-256",
    "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
}
APPROVED_SSH_KEX = {
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
}
APPROVED_SSH_KEYSIG = {
    "rsa-sha2-256", "rsa-sha2-512",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "rsa-sha2-256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
}


def check_host(data: dict, cloud: str) -> list:
    results = []
    host = (data.get("os") or {}).get("hostname") or cloud.lower()

    def add(passed, *, sev, check, control, pass_detail, fail_detail):
        results.append(_pf(passed, sev=sev, cloud=cloud, category="host",
                           resource=f"host: {host}", check=check, control=control,
                           pass_detail=pass_detail, fail_detail=fail_detail))

    def add_na(check, control, detail):
        results.append(_na(cloud, "host", f"host: {host}", check, control, detail))

    fips = data.get("fips") or {}
    fips_enabled = fips.get("fips_enabled")
    fips_mode_setup = fips.get("fips_mode_setup")
    if fips_enabled is None and fips_mode_setup is None:
        add_na("FIPS mode enabled", "SC-13", "Could not determine FIPS state")
    else:
        add(fips_enabled is True or fips_mode_setup is True, sev="HIGH",
            check="FIPS mode enabled", control="SC-13",
            pass_detail=f"FIPS mode is enabled (fips_enabled={fips_enabled}, "
                        f"fips-mode-setup={fips_mode_setup})",
            fail_detail="FIPS mode is not enabled — FIPS modules will not run in FIPS mode")

    if fips.get("fips_version") is not None or fips.get("libkcapi_version") is not None:
        add_na("Cryptographic module version current", "SC-13",
               f"FIPS module version {fips.get('fips_version')}, libkcapi "
               f"{fips.get('libkcapi_version')} collected — verify both are the current stable "
               "versions from the vendor")

    policy = fips.get("crypto_policy")
    if policy is not None:
        add(policy.upper() in ("FIPS", "FIPS:OSPP"), sev="HIGH",
            check="System crypto policy is FIPS", control="SC-13",
            pass_detail=f"Crypto policy is {policy}",
            fail_detail=f"Crypto policy is {policy}, not FIPS/FIPS:OSPP")

    encrypt = fips.get("encrypt_method")
    if encrypt is not None:
        add(encrypt == "SHA512", sev="MEDIUM",
            check="Password hashing uses SHA512", control="IA-5",
            pass_detail="ENCRYPT_METHOD is SHA512",
            fail_detail=f"ENCRYPT_METHOD is {encrypt}, not SHA512")

    ssh_crypto = data.get("ssh_crypto") or {}
    ssh_fips = ssh_crypto.get("fips_initialized")
    if ssh_fips is not None:
        add(ssh_fips is True, sev="MEDIUM",
            check="SSH initializes in FIPS mode", control="SC-13",
            pass_detail="SSH reports 'FIPS mode initialized'",
            fail_detail="SSH did not report 'FIPS mode initialized'")

    for label, key, approved in [
        ("SSH ciphers restricted to approved set", "configured_ciphers", APPROVED_SSH_CIPHERS),
        ("SSH MACs restricted to approved set", "configured_macs", APPROVED_SSH_MACS),
        ("SSH key exchange restricted to approved set", "configured_kex", APPROVED_SSH_KEX),
        ("SSH key signatures restricted to approved set", "configured_key_sig", APPROVED_SSH_KEYSIG),
    ]:
        configured = ssh_crypto.get(key)
        if not configured:
            add_na(label, "SC-13",
                   "No explicit SSH algorithm list configured — governed by the system crypto policy")
        else:
            weak = [a for a in configured if a not in approved]
            add(not weak, sev="MEDIUM", check=label, control="SC-13",
                pass_detail="Only approved algorithms are configured",
                fail_detail=f"Non-approved algorithm(s) configured: {', '.join(weak)}")

    sess = data.get("sessions") or {}
    maxlogins = sess.get("maxlogins")
    if maxlogins is None:
        add_na("Concurrent sessions limited (<=3)", "AC-10",
               "No maxlogins setting found")
    else:
        add(maxlogins <= 3, sev="LOW",
            check="Concurrent sessions limited (<=3)", control="AC-10",
            pass_detail=f"maxlogins is {maxlogins}",
            fail_detail=f"maxlogins is {maxlogins} (>3)")

    interval = sess.get("client_alive_interval")
    countmax = sess.get("client_alive_count_max")
    if interval is None or countmax is None:
        add_na("SSH idle session timeout configured", "SC-10",
               "ClientAliveInterval/ClientAliveCountMax not both set")
    else:
        add(interval <= 600 and countmax <= 1, sev="MEDIUM",
            check="SSH idle session timeout configured", control="SC-10",
            pass_detail=f"ClientAliveInterval={interval}, ClientAliveCountMax={countmax}",
            fail_detail=f"ClientAliveInterval={interval} (must be <=600) and "
                        f"ClientAliveCountMax={countmax} (must be <=1)")

    pkgs = data.get("packages") or {}
    gpgcheck = pkgs.get("gpgcheck")
    allow_unauth = pkgs.get("allow_unauthenticated")
    if gpgcheck is not None:
        add(gpgcheck is True, sev="MEDIUM",
            check="Package signature verification enabled", control="CM-14",
            pass_detail="gpgcheck is enabled",
            fail_detail="gpgcheck is not enabled — package signatures not verified")
    elif allow_unauth is not None:
        add(allow_unauth is False, sev="MEDIUM",
            check="Package signature verification enabled", control="CM-14",
            pass_detail="AllowUnauthenticated is not enabled",
            fail_detail="APT AllowUnauthenticated is true — unsigned packages permitted")
    else:
        add_na("Package signature verification enabled", "CM-14",
               "Could not determine package signature policy")

    orphaned = pkgs.get("orphaned_packages")
    remove_unused = pkgs.get("remove_unused_configured")
    if orphaned is not None:
        add(len(orphaned) == 0, sev="LOW",
            check="No orphaned/unused packages", control="CM-7",
            pass_detail="No orphaned (leaf) packages found",
            fail_detail=f"{len(orphaned)} orphaned package(s): {', '.join(orphaned[:10])}")
    elif remove_unused is not None:
        add(remove_unused is True, sev="LOW",
            check="No orphaned/unused packages", control="CM-7",
            pass_detail="APT is configured to remove unused dependencies",
            fail_detail="APT Remove-Unused-Dependencies is not enabled")
    else:
        add_na("No orphaned/unused packages", "CM-7", "Could not determine unused-package state")

    nitro = data.get("nitro") or {}
    ena = nitro.get("ena_module")
    driver = nitro.get("interface_driver")
    if driver == "ena" or ena is True:
        add(True, sev="MEDIUM", check="Nitro/ENA data-in-transit encryption", control="SC-8",
            pass_detail=f"ENA/Nitro present (module={ena}, driver={driver})",
            fail_detail="")
    elif driver is not None:
        add(False, sev="MEDIUM", check="Nitro/ENA data-in-transit encryption", control="SC-8",
            pass_detail="",
            fail_detail=f"Interface driver is '{driver}', not ena — Nitro data-in-transit "
                        "encryption is not in effect")
    else:
        add_na("Nitro/ENA data-in-transit encryption", "SC-8",
               "Could not determine ENA/Nitro state (non-AWS host or module unavailable)")

    priv = data.get("privileged") or {}
    if priv.get("sudoers") is not None or priv.get("groups") is not None:
        add_na("Privileged access restricted to documented roles", "AC-6",
               "sudoers and group membership collected as evidence — verify sudo/admin access "
               "is restricted to the users and groups in the CSP's documented RBAC")

    proc = data.get("processes") or {}
    if proc.get("running_services") is not None or proc.get("process_count") is not None:
        n_svc = len(proc.get("running_services") or [])
        add_na("Security functions/processes running", "SI-4",
               f"{n_svc} running services collected as evidence — verify the CSP's required "
               "security tooling (log forwarding, anti-malware, FIM) is present and running")

    inv = data.get("inventory") or {}
    if inv.get("count"):
        add_na("Installed software matches allow-list", "CM-7",
               f"{inv.get('count')} installed packages collected as evidence — verify each is "
               "on the CSP's documented software allow-list")

    time_sync = data.get("time_sync") or {}
    tsync = time_sync.get("time_sync_running")
    if tsync is None:
        add_na("Time synchronization service running", "SC-45", "Could not determine time sync state")
    else:
        add(tsync is True, sev="MEDIUM",
            check="Time synchronization service running", control="SC-45",
            pass_detail="A time synchronization service is active",
            fail_detail="No time synchronization service is active")

    makestep = time_sync.get("makestep")
    if makestep is not None:
        add("1 -1" in makestep, sev="LOW",
            check="Chrony drift correction configured", control="SC-45",
            pass_detail=f"makestep is '{makestep}'",
            fail_detail=f"makestep is '{makestep}', not the recommended '1 -1'")

    if time_sync.get("sources") is not None or time_sync.get("tracking") is not None:
        add_na("Time source is authorized", "SC-45",
               "chrony sources/tracking collected as evidence — verify the time source(s) "
               "are the CSP's authorized time servers")

    mem = data.get("memory_protection") or {}
    nx = mem.get("nx_enabled")
    if nx is not None:
        add(nx is True, sev="MEDIUM",
            check="NX/DEP memory protection enabled", control="SI-16",
            pass_detail="CPU 'nx' flag present — execute-disable active",
            fail_detail="CPU 'nx' flag not present — no execute-disable protection")
    aslr = mem.get("aslr")
    if aslr is not None:
        add(aslr == 2, sev="MEDIUM",
            check="ASLR fully enabled", control="SI-16",
            pass_detail="kernel.randomize_va_space is 2",
            fail_detail=f"kernel.randomize_va_space is {aslr} (must be 2)")

    av = data.get("antimalware") or {}
    av_running = av.get("agent_running")
    if av_running is None:
        add_na("Anti-malware / FIM agent running", "SI-3", "Could not determine agent state")
    else:
        add(av_running is True, sev="HIGH",
            check="Anti-malware / FIM agent running", control="SI-3",
            pass_detail=f"Detected running agent: {av.get('agent')}",
            fail_detail="No malicious-code protection / file-integrity agent detected as running")

    eicar = data.get("eicar")
    if eicar and eicar.get("attempted"):
        add(eicar.get("blocked") is True, sev="HIGH",
            check="Anti-malware blocks EICAR test file", control="SI-3",
            pass_detail="Anti-malware blocked/quarantined the EICAR test file",
            fail_detail=eicar.get("detail") or "EICAR test file was not blocked")

    dns = data.get("dnssec") or {}
    bad = dns.get("servfail_on_bad")
    good = dns.get("noerror_on_good")
    if bad is None and good is None:
        add_na("DNSSEC validation performed by resolver", "SC-21", "DNSSEC could not be tested")
    else:
        add(bad is True and good is True, sev="MEDIUM",
            check="DNSSEC validation performed by resolver", control="SC-21",
            pass_detail="Resolver returns SERVFAIL on a bad signature and NOERROR on a good one",
            fail_detail=f"DNSSEC validation not confirmed (servfail_on_bad={bad}, noerror_on_good={good})")

    tls = data.get("tls") or {}
    versions = tls.get("versions") or {}
    if versions:
        weak = versions.get("tls1") is True or versions.get("tls1_1") is True
        add(not weak, sev="HIGH",
            check="Weak TLS versions disabled (TLS 1.0/1.1)", control="SC-8",
            pass_detail=f"{tls.get('target')} rejects TLS 1.0 and TLS 1.1",
            fail_detail=f"{tls.get('target')} accepts TLS 1.0/1.1 — deprecated protocols enabled")

    return results


def check_ai(data: dict, cloud: str) -> list:
    results = []

    if "bedrock_invocation_logging" in data:
        cfg = data.get("bedrock_invocation_logging") or {}
        has_destination = bool(cfg.get("cloudWatchConfig") or cfg.get("s3Config"))
        results.append(_pf(
            has_destination, sev="HIGH", cloud=cloud, category="ai",
            resource="bedrock: model invocation logging",
            check="Bedrock model invocation logging enabled", control="AU-2",
            pass_detail="Model invocation logging delivers to CloudWatch and/or S3",
            fail_detail="Model invocation logging is not configured — no audit trail of "
                        "model prompts/completions"))

    if "bedrock_guardrails" in data:
        guardrails = data.get("bedrock_guardrails") or []
        results.append(_pf(
            len(guardrails) > 0, sev="MEDIUM", cloud=cloud, category="ai",
            resource="bedrock: guardrails",
            check="Bedrock guardrail configured", control="SI-10",
            pass_detail=f"{len(guardrails)} guardrail(s) configured",
            fail_detail="No Bedrock guardrails configured — no content/prompt filtering "
                        "on model input/output"))

    for model in data.get("bedrock_custom_models", []):
        name = model.get("modelName") or model.get("modelArn", "unknown")
        results.append(_pf(
            bool(model.get("modelKmsKeyArn")), sev="HIGH", cloud=cloud, category="ai",
            resource=f"bedrock custom model: {name}",
            check="Bedrock custom model encrypted with CMK", control="SC-28",
            pass_detail="Custom model encrypted with a customer-managed KMS key",
            fail_detail="Custom model has no customer-managed KMS key (modelKmsKeyArn) — "
                        "not encrypted with a CMK"))

    # Azure OpenAI
    for acct in data.get("openai_accounts", []):
        name = acct.get("name", "unknown")
        results.append(_pf(
            bool(acct.get("diagnostic_logging")), sev="HIGH", cloud=cloud, category="ai",
            resource=f"azure openai: {name}",
            check="Azure OpenAI diagnostic logging enabled", control="AU-2",
            pass_detail="Diagnostic settings deliver model telemetry to a log destination",
            fail_detail="Azure OpenAI has no diagnostic logging — prompts/completions are not audited"))
        results.append(_pf(
            bool(acct.get("rai_policies")), sev="MEDIUM", cloud=cloud, category="ai",
            resource=f"azure openai: {name}",
            check="Azure OpenAI content filter configured", control="SI-10",
            pass_detail=f"{len(acct.get('rai_policies') or [])} RAI policy(ies)",
            fail_detail="No RAI / content-filter policy on the OpenAI account"))
        key_source = str(acct.get("encryption_key_source") or "")
        if key_source:
            results.append(_pf(
                "keyvault" in key_source.lower() or key_source == "Microsoft.Keyvault",
                sev="HIGH", cloud=cloud, category="ai",
                resource=f"azure openai: {name}",
                check="Azure OpenAI encrypted with CMK", control="SC-28",
                pass_detail="Customer-managed key encryption configured",
                fail_detail="Azure OpenAI uses platform-managed keys — CMK not configured"))
        pna = str(acct.get("public_network_access") or "").lower()
        if pna:
            results.append(_pf(
                pna == "disabled", sev="MEDIUM", cloud=cloud, category="ai",
                resource=f"azure openai: {name}",
                check="Azure OpenAI public network access disabled", control="SC-7",
                pass_detail="Public network access disabled",
                fail_detail="Azure OpenAI allows public network access"))
        if acct.get("disable_local_auth") is not None:
            results.append(_pf(
                acct.get("disable_local_auth") is True, sev="MEDIUM", cloud=cloud, category="ai",
                resource=f"azure openai: {name}",
                check="Azure OpenAI local keys disabled", control="IA-5",
                pass_detail="Local (API key) authentication disabled — Entra only",
                fail_detail="Local API keys are enabled — prefer Entra authentication"))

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
    "host":          check_host,
    "ai":            check_ai,
}


def analyze(output_dir: Path, scope: dict = None) -> list:
    """
    Walk an evidence output directory, load each JSON file, run the appropriate
    checks, and return all results (PASS / FAIL / N/A) across every resource.
    Cross-resource checks run last against the merged per-cloud evidence.
    """
    from analyzers.scope import filter_results

    all_results = []
    merged = {}

    for json_file in output_dir.rglob("*.json"):
        if json_file.name in ("MANIFEST.json", "assessment.json", "INDEX.json"):
            continue
        if json_file.parent.name == "controls":
            continue

        package = _load(json_file)
        category = package.get("metadata", {}).get("category")
        cloud = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}.get(
            json_file.parent.name.lower(), json_file.parent.name.upper())
        cat_data = package.get("data", {})

        merged.setdefault(cloud, {}).update(cat_data)

        checker = CHECKERS.get(category)
        if checker:
            all_results.extend(checker(cat_data, cloud))

    for cloud, cloud_data in merged.items():
        all_results.extend(check_cross(cloud_data, cloud))

    return filter_results(all_results, scope)


def findings_only(results: list) -> list:
    """Filter a result list down to failures (the classic 'findings')."""
    return [r for r in results if r["status"] == "FAIL"]
