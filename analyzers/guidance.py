"""Auditor guidance catalog: maps a check name to its controls, finding rationale, and assessor note."""

GUIDANCE = {

    # IAM
    "MFA enabled on user": {
        "controls": ["IA-02(01)", "IA-02(02)", "AC-07", "IA-05"],
        "rationale": (
            "If multi-factor authentication is not enabled for a user with console "
            "access, the account can be compromised with a single stolen credential. "
            "This is a finding for any human user."
        ),
        "note": "Service/programmatic identities may authenticate by access key rather than MFA.",
    },
    "Access key rotated within 90 days": {
        "controls": ["IA-05", "IA-05(01)", "AC-02(03)"],
        "rationale": (
            "An access key older than 90 days has not been rotated within the required "
            "period, increasing the window of exposure if it is leaked. This is a finding."
        ),
        "note": "Confirm the CSP's documented rotation period; 90 days is the FedRAMP baseline.",
    },
    "No user-managed service account keys": {
        "controls": ["IA-05", "IA-05(01)", "AC-06"],
        "rationale": (
            "User-managed service account keys are long-lived static credentials that "
            "are rarely rotated and easily leaked. Their presence is a finding; prefer "
            "Workload Identity / short-lived credentials."
        ),
        "note": "Google-managed keys used internally are not user-managed and are acceptable.",
    },
    "No primitive roles for human principals": {
        "controls": ["AC-06", "AC-06(01)", "AC-06(02)", "AC-06(05)"],
        "rationale": (
            "Granting primitive roles (Owner/Editor) to human principals violates least "
            "privilege by conferring broad, project-wide permissions. This is a finding."
        ),
        "note": "Prefer predefined or custom roles scoped to the minimum required permissions.",
    },
    "Password minimum length >= 14": {
        "controls": ["IA-05", "IA-05(01)", "AC-07"],
        "rationale": (
            "A minimum password length below 14 characters weakens resistance to "
            "brute-force and guessing attacks. This is a finding."
        ),
        "note": (
            "Evaluate against the account password policy in effect for all IAM users. "
            "Entra ID cloud passwords are fixed at 8 characters and cannot be raised; "
            "treat banned-password protection, MFA, and passwordless as compensating controls."
        ),
    },
    "Password reuse prevention >= 24": {
        "controls": ["IA-05", "IA-05(01)"],
        "rationale": (
            "If fewer than 24 previous passwords are remembered, users can cycle back to "
            "a compromised password, defeating rotation. This is a finding."
        ),
        "note": (
            "The FedRAMP baseline prohibits reuse of the last 24 passwords. "
            "Entra ID only blocks reuse of the current password and that history depth is not configurable."
        ),
    },
    "Password expiry <= 90 days": {
        "controls": ["IA-05", "IA-05(01)"],
        "rationale": (
            "A maximum password age greater than 90 days leaves credentials valid past "
            "the required rotation window. This is a finding."
        ),
        "note": (
            "Confirm the CSP's documented maximum password age. On Entra ID this is "
            "passwordValidityPeriodInDays on each managed domain; 2147483647 or unset "
            "means never expire. Per-user DisablePasswordExpiration overrides the domain."
        ),
    },
    "Password complexity enforced": {
        "controls": ["IA-05", "IA-05(01)"],
        "rationale": (
            "Without complexity requirements (upper, lower, number, symbol), passwords "
            "are more susceptible to guessing. This is a finding."
        ),
        "note": (
            "Evaluate the full set of complexity requirements against the CSP policy. "
            "Entra ID requires 3 of 4 character classes on cloud passwords and cannot be disabled."
        ),
    },
    "Banned password protection enabled": {
        "controls": ["IA-05", "IA-05(01)", "IA-05(04)"],
        "rationale": (
            "Without Microsoft Entra Password Protection, users can set passwords from "
            "the global banned list (and any custom banned terms). This is a finding."
        ),
        "note": "Enable banned password check (global list at minimum; add organization-specific terms).",
    },
    "No users exempt from password expiry": {
        "controls": ["IA-05", "IA-05(01)", "AC-02(03)"],
        "rationale": (
            "A user with DisablePasswordExpiration ignores the domain maximum password "
            "age, leaving a credential valid indefinitely. This is a finding."
        ),
        "note": "Clear passwordPolicies DisablePasswordExpiration unless the account is a documented break-glass exception.",
    },
    "No wildcard admin (Action:* on Resource:*)": {
        "controls": ["AC-06", "AC-06(01)", "AC-06(10)", "AC-03"],
        "rationale": (
            "A policy allowing Action:* on Resource:* grants unrestricted administrative "
            "access, violating least privilege. This is a finding unless the identity is a "
            "documented break-glass role with compensating controls."
        ),
        "note": "Check both attached managed policies and inline policies for the identity.",
    },
    "Root account MFA enabled": {
        "controls": ["IA-02(01)", "AC-06", "AC-06(05)"],
        "rationale": (
            "The root account has unrestricted access to the account; if MFA is not "
            "enabled on it, a single stolen credential compromises everything. This is a finding."
        ),
        "note": "Hardware MFA is recommended for the root/management account.",
    },
    "No root account access keys": {
        "controls": ["IA-02", "AC-06", "AC-06(05)"],
        "rationale": (
            "Root account access keys provide programmatic unrestricted access and should "
            "never exist. Their presence is a finding; delete them."
        ),
        "note": "The root account should be used only for the few tasks that require it.",
    },

    "Federated identity provider (SAML/OIDC) configured": {
        "controls": ["IA-02", "IA-08", "IA-08(01)", "IA-08(02)", "AC-02", "AC-02(01)"],
        "rationale": (
            "FedRAMP expects workforce authentication to be federated to an approved identity "
            "provider via SAML or OIDC (centralized SSO), rather than local/standalone accounts. "
            "Absence of a configured SAML/OIDC identity provider is evidence to verify that "
            "federation/SSO is in place."
        ),
        "note": (
            "AWS federation can also be delivered via IAM Identity Center rather than an IAM "
            "SAML/OIDC provider; confirm the actual SSO mechanism with the CSP."
        ),
    },
    "No classic administrators": {
        "controls": ["AC-02", "AC-06", "AC-06(01)", "AC-06(05)"],
        "rationale": (
            "Azure classic (co-)administrators hold full legacy subscription control outside "
            "modern RBAC and cannot be scoped. Any classic administrator is a finding — migrate "
            "to Azure RBAC role assignments."
        ),
        "note": "Classic administrators predate RBAC and should be removed.",
    },
    "No custom roles with wildcard permissions": {
        "controls": ["AC-06", "AC-06(01)", "AC-06(10)"],
        "rationale": (
            "A custom role that grants a wildcard ('*') action/permission confers unbounded "
            "privilege, defeating least privilege. This is a finding — scope custom roles to the "
            "specific actions required."
        ),
        "note": "Applies to Azure custom role definitions and GCP custom roles.",
    },
    "Subscription owners within expected range": {
        "controls": ["AC-06", "AC-06(01)", "AC-06(05)", "AC-02"],
        "rationale": (
            "There should be a small, controlled number of subscription Owners — the FedRAMP/CIS "
            "guidance is between 1 and 3. Zero owners risks loss of recoverable control; more "
            "than three over-distributes full administrative access. Either case is a finding."
        ),
        "note": "Count is of Owner role assignments scoped at the subscription level.",
    },
    "No guest accounts with privileged roles": {
        "controls": ["AC-02", "AC-02(01)", "AC-06", "AC-03", "PS-03"],
        "rationale": (
            "A guest (external) account holding Owner, Contributor, or User Access Administrator "
            "grants standing privileged access to an identity outside the organization. This is a "
            "finding — external users should not hold privileged roles."
        ),
        "note": "Review guest/B2B accounts and remove or scope down any privileged assignments.",
    },
    "Global Administrator count within expected range": {
        "controls": ["AC-06", "AC-06(01)", "AC-06(05)", "AC-02"],
        "rationale": (
            "Standing Global Administrator membership is unrestricted directory control. Fewer than "
            "one leaves the tenant unrecoverable; more than five over-distributes break-glass "
            "privilege. Either case is a finding."
        ),
        "note": "Prefer Privileged Identity Management eligible assignments over standing Global Admins.",
    },
    "Conditional Access requires MFA": {
        "controls": ["IA-02(01)", "IA-02(02)", "AC-07"],
        "rationale": (
            "Without an enabled Conditional Access policy that grants MFA, Entra sign-ins can "
            "succeed with a password alone. This is a finding for workforce access."
        ),
        "note": "Report-only policies do not enforce MFA and do not satisfy this check.",
    },
    "No high/critical Defender vulnerabilities": {
        "controls": ["RA-05", "RA-05(02)", "SI-02", "SI-02(02)"],
        "rationale": (
            "A high or critical Defender for Cloud vulnerability sub-assessment (e.g. a CVE on a "
            "VM or container image) is a known exploitable weakness. This is a finding against the "
            "CSP's remediation timelines."
        ),
        "note": "Sub-assessments are the individual per-resource findings behind a Defender assessment.",
    },
    "Subscription Owner not assigned to users": {
        "controls": ["AC-06", "AC-06(01)", "AC-06(05)", "AC-02"],
        "rationale": (
            "Assigning the Owner role directly to a user at subscription scope grants standing "
            "full control. Prefer group-based assignment and just-in-time elevation (PIM); a "
            "direct user Owner assignment is a finding to review."
        ),
        "note": "Owner is the built-in role granting full access including access management.",
    },
    "Service account key rotated within 90 days": {
        "controls": ["IA-05", "IA-05(01)", "AC-02(03)"],
        "rationale": (
            "A user-managed service account key older than 90 days has not been rotated within "
            "the required window, extending exposure if leaked. This is a finding."
        ),
        "note": "Prefer short-lived credentials / Workload Identity over user-managed keys entirely.",
    },
    "No active high/critical SCC misconfigurations": {
        "controls": ["CM-06", "CM-06(01)", "RA-05", "CA-07"],
        "rationale": (
            "An active high or critical Security Command Center misconfiguration finding "
            "represents a resource deviating from a secure baseline. This is a finding to be "
            "tracked to closure per the CSP's remediation timelines."
        ),
        "note": "Triage SCC misconfigurations against the POA&M and required remediation SLAs.",
    },
    "Notification channels verified": {
        "controls": ["IR-06", "IR-06(01)", "SI-04(05)"],
        "rationale": (
            "An enabled notification channel that is not verified may silently fail to deliver "
            "alerts, so incidents go unnoticed. An unverified enabled channel is a finding."
        ),
        "note": "Verify each notification channel (email/SMS/etc.) so alert delivery is confirmed.",
    },
    "Serial port access disabled": {
        "controls": ["AC-17", "AC-17(01)", "SC-07a"],
        "rationale": (
            "Interactive serial console access lets a user connect to an instance in a way that "
            "bypasses network firewall controls. Enabling serial-port access is a finding."
        ),
        "note": "Set the instance metadata 'serial-port-enable' to false (or leave unset).",
    },
    "No public IAM members": {
        "controls": ["AC-03", "AC-06", "SC-07a"],
        "rationale": (
            "An IAM binding granting a role to allUsers or allAuthenticatedUsers exposes the "
            "resource/project to the entire internet. This is a finding."
        ),
        "note": "allUsers is fully public; allAuthenticatedUsers is any Google account.",
    },
    "DDoS protection plan configured": {
        "controls": ["SC-05", "SC-05(01)", "SC-05(02)"],
        "rationale": (
            "Without an Azure DDoS Protection plan, internet-facing resources rely only on basic "
            "platform protection. For availability-sensitive systems the absence of a standard "
            "DDoS plan is a finding."
        ),
        "note": "Primarily a Moderate/High-baseline availability control.",
    },
    "VPC not in auto-subnet mode": {
        "controls": ["SC-07a", "CM-06", "CM-07b"],
        "rationale": (
            "An auto-mode VPC automatically creates a subnet in every region, expanding the "
            "network footprint beyond what is needed. Custom mode (explicit subnets) is preferred; "
            "auto mode is a finding for least-functionality."
        ),
        "note": "Convert auto-mode networks to custom mode and define only required subnets.",
    },
    "Subnet private Google access enabled": {
        "controls": ["SC-07a", "SC-07(04)(f)", "AC-04"],
        "rationale": (
            "Without Private Google Access, VMs without external IPs reach Google APIs over the "
            "public internet. Disabled Private Google Access is a finding for boundary protection."
        ),
        "note": "Private Google Access keeps API traffic on Google's internal network.",
    },
    "SQL Database TDE (encryption at rest)": {
        "controls": ["SC-28", "SC-28(01)", "SC-13b", "CP-09(08)"],
        "rationale": (
            "Azure SQL Transparent Data Encryption (TDE) encrypts the database, backups, and "
            "transaction logs at rest. If TDE is disabled, the database is not encrypted at rest "
            "— a finding for any database holding Federal or sensitive data."
        ),
        "note": "TDE is on by default for new databases; confirm it was not disabled.",
    },
    "SQL Server auditing enabled": {
        "controls": ["AU-02", "AU-03", "AU-12a", "AU-12b"],
        "rationale": (
            "Without SQL Server auditing, database events (logins, queries, permission changes) "
            "are not recorded for review. Auditing being disabled is a finding."
        ),
        "note": "Route audit logs to a Log Analytics workspace or storage account for retention.",
    },
    "SQL Server Entra (AD) admin configured": {
        "controls": ["IA-02", "IA-02(01)", "AC-02", "AC-02(01)"],
        "rationale": (
            "Without a Microsoft Entra (Azure AD) administrator, the SQL server relies solely on "
            "local SQL authentication, which is not centrally managed or MFA-capable. Absence of "
            "an Entra admin is a finding — prefer centralized identity."
        ),
        "note": "An Entra admin enables Azure AD authentication and central account management.",
    },
    "No default route to the Internet": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(04)(h)"],
        "rationale": (
            "A user-defined route sending 0.0.0.0/0 directly to the Internet next hop bypasses "
            "firewall/NAT egress controls. A default Internet route is a finding — route egress "
            "through an inspected appliance."
        ),
        "note": "Send 0.0.0.0/0 to a virtual appliance / Azure Firewall rather than 'Internet'.",
    },
    "Defender agent auto-provisioning enabled": {
        "controls": ["CA-07", "SI-04", "SI-04(02)", "RA-05"],
        "rationale": (
            "With Microsoft Defender auto-provisioning off, newly created resources do not "
            "automatically receive the monitoring agent, creating blind spots in continuous "
            "monitoring. This is a finding."
        ),
        "note": "Enable auto-provisioning so the Log Analytics/Defender agent deploys automatically.",
    },
    "SQL Server public network access disabled": {
        "controls": ["AC-03", "AC-04", "SC-07a", "SC-07(03)"],
        "rationale": (
            "An Azure SQL logical server with public network access enabled is reachable from the "
            "internet. This is a finding unless restricted to private endpoints / selected networks."
        ),
        "note": "Prefer private endpoints and disable public network access.",
    },
    "SQL Server minimum TLS 1.2": {
        "controls": ["SC-08", "SC-08(01)", "SC-13b", "AC-17(02)"],
        "rationale": (
            "If the SQL server's minimum TLS version is below 1.2, clients can connect using weak, "
            "deprecated transport encryption. This is a finding."
        ),
        "note": "Set the minimal TLS version to 1.2 on the logical server.",
    },
    "Storage account customer-managed key encryption": {
        "controls": ["SC-12", "SC-12(02)", "SC-13b", "SC-28(01)"],
        "rationale": (
            "Where customer-managed keys are required, a storage account encrypted only with "
            "Microsoft-managed keys is a finding because the customer cannot control the key lifecycle."
        ),
        "note": "Configure encryption with a Key Vault (Microsoft.Keyvault) customer-managed key.",
    },
    "GCS bucket not public via IAM": {
        "controls": ["AC-03", "AC-04", "SC-07a", "AC-06"],
        "rationale": (
            "A GCS bucket whose IAM policy grants a role to allUsers or allAuthenticatedUsers "
            "exposes its objects publicly. This is a finding unless the bucket is intentionally public."
        ),
        "note": "Review bucket IAM for allUsers/allAuthenticatedUsers members.",
    },
    "Managed disk customer-managed key encryption": {
        "controls": ["SC-12", "SC-12(02)", "SC-13b", "SC-28(01)"],
        "rationale": (
            "Where customer-managed keys are required, an Azure managed disk encrypted only with "
            "a platform-managed key is a finding because the customer cannot manage the key lifecycle."
        ),
        "note": "Configure disk encryption sets backed by a Key Vault customer-managed key.",
    },
    "GCS bucket CMEK encryption": {
        "controls": ["SC-12", "SC-12(02)", "SC-13b", "SC-28(01)"],
        "rationale": (
            "Where customer-managed encryption keys (CMEK) are required, a GCS bucket relying on "
            "Google-managed encryption is a finding because the customer cannot control the key."
        ),
        "note": "Set a default KMS key (CMEK) on the bucket.",
    },
    "Audit log metric filters configured": {
        "controls": ["AU-06", "AU-06(01)", "SI-04", "SI-04(02)"],
        "rationale": (
            "Without log-based metrics on audit events (IAM policy changes, ownership changes, "
            "etc.), security-relevant activity is not surfaced for alerting. Absence of audit "
            "metric filters is a finding."
        ),
        "note": "GCP equivalent of the CIS metric-filter alarms — pair with alerting policies.",
    },
    "Diagnostic setting has a log destination": {
        "controls": ["AU-06", "AU-06(01)", "AU-04", "AU-11"],
        "rationale": (
            "A diagnostic setting with no destination (Log Analytics workspace, storage account, "
            "or event hub) collects nothing durable — logs are not retained or reviewable. This "
            "is a finding."
        ),
        "note": "Route diagnostic logs to a workspace/storage for retention and analysis.",
    },
    "Administrative and Security logs enabled": {
        "controls": ["AU-02", "AU-03", "AU-12a"],
        "rationale": (
            "The diagnostic setting must enable the Administrative and Security log categories to "
            "capture control-plane and security events. If either is disabled, there are audit "
            "gaps — a finding."
        ),
        "note": "Enable at least the Administrative and Security categories on the setting.",
    },
    "No orphaned public IP addresses": {
        "controls": ["CM-08", "CM-08(01)", "SC-07a"],
        "rationale": (
            "An allocated public IP not associated with any resource is unmanaged attack surface "
            "(and cost). Orphaned public IPs are a finding — release or associate them."
        ),
        "note": "Identifies allocated standing public IPs with no ipConfiguration attached.",
    },
    "Private endpoints in use": {
        "controls": ["SC-07a", "SC-07(04)(f)", "AC-04"],
        "rationale": (
            "Private endpoints keep traffic to Azure PaaS services (Storage, SQL, Key Vault, etc.) "
            "on the private network instead of public endpoints. Absence of any private endpoints "
            "suggests PaaS services are reached publicly — evidence to verify private connectivity."
        ),
        "note": "Positive evidence of private connectivity; pair with public-access-disabled checks.",
    },

    # Network
    "No unrestricted ingress on admin ports": {
        "controls": ["AC-04", "AC-04(21)", "CM-07b", "CM-07(01)(b)", "SC-02", "SC-04",
                     "SC-07a", "SC-07c", "SC-07(03)", "SC-07(05)", "SC-07(12)",
                     "SC-07(18)", "SC-07(20)", "SC-07(21)"],
        "rationale": (
            "Ingress from 0.0.0.0/0 to administrative ports (e.g. 22/SSH, 3389/RDP) or "
            "all protocols exposes management surfaces to the internet. The ports and "
            "protocols allowed must match those the CSP has defined; anything broader "
            "is a finding."
        ),
        "note": (
            "Review each rule's description to confirm the function of the security "
            "group and that it is necessary for the system to operate."
        ),
    },
    "Default SG restricts all traffic": {
        "controls": ["SC-07a", "SC-07c", "SC-07(05)", "CM-07b", "AC-04"],
        "rationale": (
            "The default security group should deny all inbound and outbound traffic so "
            "that resources not explicitly configured are not silently exposed. Permissive "
            "default rules are a finding."
        ),
        "note": "Resources should be attached to purpose-built groups, not the default group.",
    },
    "VPC flow logs enabled": {
        "controls": ["AU-03", "AU-06(03)", "AU-12b", "SC-07a", "SI-04(16)"],
        "rationale": (
            "Review FlowLogStatus for each VPC. If it is not Active, network traffic is "
            "not being captured for audit and this is a finding."
        ),
        "note": "Flow logs provide the network audit trail relied on by AU and SI-4 controls.",
    },
    "NSG flow logs enabled": {
        "controls": ["AU-03", "AU-06(03)", "AU-12b", "SC-07a", "SI-04(16)"],
        "rationale": (
            "If Network Watcher flow logs are not enabled on an NSG (or its parent VNet), "
            "accepted and denied traffic is not retained for audit. This is a finding."
        ),
        "note": "The Azure equivalent of VPC flow logs. Retention should meet AU-11 (typically 365 days).",
    },
    "No unrestricted ingress on database ports": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(03)", "SC-07(05)"],
        "rationale": (
            "An NSG rule allowing the Internet inbound to a database port (SQL 1433, MySQL 3306, "
            "PostgreSQL 5432, Oracle 1521, Mongo 27017, Redis 6379, Elastic 9200) exposes the "
            "datastore directly to the internet. This is a finding — databases must not be "
            "internet-reachable."
        ),
        "note": "Restrict database access to application subnets / private endpoints.",
    },
    "No allow-any NSG rule from Internet": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(05)", "CM-07b"],
        "rationale": (
            "An NSG Allow-inbound rule for any port and any protocol from the Internet "
            "(destination *, protocol *) opens the resource completely. This is a finding — "
            "scope rules to the specific ports and protocols required."
        ),
        "note": "Overly broad allow rules defeat the purpose of network segmentation.",
    },
    "Application Gateway WAF enabled": {
        "controls": ["SC-07(04)(c)", "SI-04(10)", "SC-07a", "AC-04"],
        "rationale": (
            "An internet-facing Application Gateway without a Web Application Firewall (WAF "
            "configuration or attached WAF policy) provides no application-layer inspection of "
            "inbound traffic. This is a finding — enable WAF (WAF_v2 SKU) with the OWASP ruleset."
        ),
        "note": (
            "The Azure equivalent of an internet-facing load balancer without a WAF. Requires the "
            "WAF_v2 tier or an attached Web Application Firewall policy."
        ),
    },
    "No unrestricted firewall ingress": {
        "controls": ["AC-04", "AC-04(21)", "CM-07b", "SC-02", "SC-07a", "SC-07c",
                     "SC-07(03)", "SC-07(05)"],
        "rationale": (
            "A firewall rule allowing ingress from 0.0.0.0/0 to administrative ports or "
            "all protocols exposes the resource to the internet and is a finding unless "
            "explicitly required and documented by the CSP."
        ),
        "note": "Confirm the ports and protocols allowed match those defined by the CSP.",
    },
    "Subnet flow logs enabled": {
        "controls": ["AU-03", "AU-06(03)", "AU-12b", "SC-07a", "SI-04(16)"],
        "rationale": (
            "If the subnet is not covered by an active flow log, its traffic is not "
            "captured for audit and this is a finding."
        ),
        "note": "Subnet coverage may be inherited from a VPC-level flow log.",
    },
    "No unrestricted NACL ingress on admin ports": {
        "controls": ["AC-04", "AC-04(21)", "SC-02", "SC-07a", "SC-07c", "SC-07(05)"],
        "rationale": (
            "A network ACL that allows 0.0.0.0/0 to administrative ports weakens the "
            "subnet's boundary protection and is a finding unless documented by the CSP."
        ),
        "note": "NACLs are stateless; evaluate inbound and outbound rules independently.",
    },
    "REST API resource policy not public": {
        "controls": ["AC-03", "AC-04", "AC-04(21)", "SC-07a"],
        "rationale": (
            "A resource policy granting access to all principals (Principal:\"*\") with "
            "no condition exposes the API publicly and is a finding unless the API is "
            "intended to be public and compensating controls are documented."
        ),
        "note": "Evaluate the effective policy, accounting for any Condition constraints.",
    },

    "NAT gateway available": {
        "controls": ["AC-04", "AC-04(21)", "SC-02", "SC-07a", "SC-07c", "SC-07(03)",
                     "SC-07(04)(a)", "SC-07(04)(f)", "SC-07(04)(h)", "SC-07(08)", "SI-04(23)"],
        "rationale": (
            "A NAT gateway lets private subnets reach the internet while blocking inbound "
            "connections. If its state is not 'available' (e.g. 'pending' or 'failed'), the "
            "boundary path it provides is not functioning as designed. This is a finding to "
            "investigate."
        ),
        "note": "Confirm the NAT gateway's subnet and VPC match the documented network design.",
    },
    "No blackhole routes": {
        "controls": ["AC-04", "AC-04(21)", "SC-02", "SC-03", "SC-07a", "SC-07b",
                     "SC-07(04)(b)", "SC-07(04)(f)", "SC-07(04)(h)"],
        "rationale": (
            "A route in the 'blackhole' state points at a target that no longer exists, so "
            "traffic matching it is silently dropped — a sign of drift from the intended "
            "flow-control design. This is a finding to review and clean up."
        ),
        "note": "Active routes show State 'active'; blackhole routes indicate a missing target.",
    },
    "Interface VPC endpoint uses FIPS DNS": {
        "controls": ["AC-04", "AC-04(21)", "SC-02", "SC-03", "SC-07a", "SC-07(04)(f)",
                     "SC-07(04)(h)", "SC-08(01)", "SC-13b"],
        "rationale": (
            "An interface VPC endpoint should expose a FIPS (or US-GOV) DNS name so service "
            "traffic uses the FIPS-validated endpoint. A Moderate system should use FIPS in "
            "the DNS name or a US-GOV endpoint; a High system must use US-GOV. No such name "
            "is a finding for FIPS-required environments."
        ),
        "note": (
            "Gateway endpoints (S3/DynamoDB) are evaluated separately; this check applies to "
            "Interface endpoints that expose DNS entries."
        ),
    },

    # Storage
    "Bucket encryption at rest": {
        "controls": ["AU-09a", "AU-09(03)", "CP-09d", "CP-09(08)", "SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "For each bucket the SSEAlgorithm must be either aws:kms or AES256. If it "
            "is neither, the bucket is not encrypting objects at rest and this is a finding."
        ),
        "note": (
            "S3 bucket encryption is on by default, encrypting new objects with "
            "S3-managed keys (SSE-S3). Where SSE-KMS is used instead for greater key "
            "control, review the rotation policy of the customer-managed KMS key."
        ),
    },
    "Public access blocked": {
        "controls": ["AC-03", "AC-04", "SC-07a", "AC-06"],
        "rationale": (
            "If account/bucket-level public access block is not fully enabled, a bucket "
            "or object ACL could expose data to the internet. This is a finding."
        ),
        "note": "Public Access Block should be enforced at both the account and bucket level.",
    },
    "Versioning enabled": {
        "controls": ["CP-09", "CP-09d", "CP-10", "SI-07"],
        "rationale": (
            "Without versioning, objects overwritten or deleted (maliciously or in error) "
            "cannot be recovered. This is a finding where the data requires recoverability."
        ),
        "note": "Pair versioning with MFA-delete and lifecycle rules for stronger protection.",
    },
    "Storage account blob versioning enabled": {
        "controls": ["CP-09", "CP-09d", "CP-10", "SI-07"],
        "rationale": (
            "Without blob versioning, overwritten or deleted blobs cannot be restored. This is a "
            "finding where the storage account holds recoverable audit or operational data."
        ),
        "note": "Enable blob versioning and a delete-retention policy on the storage account.",
    },
    "Server access logging enabled": {
        "controls": ["AU-02", "AU-03", "AU-12a", "AU-09"],
        "rationale": (
            "Without server access logging, requests against the bucket are not recorded "
            "and cannot be reviewed during an investigation. This is a finding."
        ),
        "note": "Access logs should be delivered to a separate, restricted logging bucket.",
    },
    "Bucket policy enforces TLS": {
        "controls": ["SC-08", "SC-08(01)", "SC-13b"],
        "rationale": (
            "Without a bucket policy that denies non-TLS (aws:SecureTransport false) "
            "requests, objects can be transmitted in cleartext, which is a finding."
        ),
        "note": "Enforced via a Deny statement conditioned on aws:SecureTransport.",
    },
    "Bucket not public via policy/ACL": {
        "controls": ["AC-03", "AC-04", "SC-07a", "AC-06"],
        "rationale": (
            "A bucket policy or ACL granting access to all principals exposes stored data "
            "to the internet. This is a finding unless the bucket is intended to be public."
        ),
        "note": "Both the resource policy and the bucket/object ACLs must be evaluated.",
    },
    "Volume encryption at rest": {
        "controls": ["CP-09d", "CP-09(08)", "SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "If the volume is not encrypted, any backups (snapshots) taken from it "
            "are also unencrypted. This is a finding if the volume contains Federal "
            "data or sensitive metadata."
        ),
        "note": (
            "EBS encryption uses a KMS key. Where a customer-managed key is used, the "
            "key rotation policy should also be reviewed."
        ),
    },
    "Database encryption at rest": {
        "controls": ["CP-09(01)", "SC-08", "SC-08(01)", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "If StorageEncrypted is not True for a database cluster or instance, the "
            "database is not encrypted at rest and this is a finding."
        ),
        "note": "If no databases are present, the CSP does not leverage this service.",
    },
    "Database not publicly accessible": {
        "controls": ["AC-03", "AC-04", "SC-07a", "SC-07(03)"],
        "rationale": (
            "A database reachable from the public internet dramatically increases attack "
            "surface. If PubliclyAccessible is true, this is a finding."
        ),
        "note": "Databases should sit in private subnets reachable only from application tiers.",
    },
    "Auto minor version upgrade": {
        "controls": ["SI-02", "SI-02(02)", "CM-02", "RA-05"],
        "rationale": (
            "With automatic minor version upgrades disabled, security patches are not "
            "applied automatically, leaving known vulnerabilities unaddressed. This is a "
            "finding unless patching is handled by a documented alternate process."
        ),
        "note": "Confirm the CSP's patch management process if auto-upgrade is intentionally off.",
    },
    "Blob public access disabled": {
        "controls": ["AC-03", "AC-04", "SC-07a", "AC-06"],
        "rationale": (
            "If the storage account allows public blob access, containers/blobs can be "
            "exposed anonymously to the internet. This is a finding."
        ),
        "note": "Disable 'allow blob public access' at the storage-account level.",
    },
    "HTTPS-only enforced": {
        "controls": ["SC-08", "SC-08(01)", "SC-13b"],
        "rationale": (
            "If secure transfer is not required, data can be read or written over "
            "unencrypted HTTP, exposing it in transit. This is a finding."
        ),
        "note": "Enable 'secure transfer required' on the storage account.",
    },
    "Minimum TLS 1.2+": {
        "controls": ["SC-08", "SC-08(01)", "SC-13b", "AC-17(02)"],
        "rationale": (
            "Allowing TLS 1.0/1.1 permits weak, deprecated protocol versions for data in "
            "transit. If the minimum is below TLS 1.2, this is a finding."
        ),
        "note": "FedRAMP requires TLS 1.2 or higher using FIPS-validated cryptography.",
    },
    "Network access restricted (default deny)": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(05)"],
        "rationale": (
            "A storage account with default network action 'Allow' is reachable from any "
            "network. It should default-deny with explicit allow rules; otherwise this is "
            "a finding."
        ),
        "note": "Use service endpoints / private endpoints and a default-deny network rule set.",
    },
    "Disk encryption at rest": {
        "controls": ["SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "An unencrypted managed disk exposes its data at rest. This is a finding if "
            "the disk contains Federal data or sensitive metadata."
        ),
        "note": "Confirm encryption uses platform-managed or customer-managed keys as required.",
    },
    "Customer-managed encryption key": {
        "controls": ["SC-12", "SC-12(02)", "SC-13b", "SC-28(01)"],
        "rationale": (
            "Where the CSP is required to control its own keys, reliance on provider-"
            "managed default keys is a finding because the customer cannot manage the key "
            "lifecycle."
        ),
        "note": "Applies where the SSP commits to customer-managed (CMK) encryption.",
    },
    "Object versioning enabled": {
        "controls": ["CP-09", "CP-10", "SI-07"],
        "rationale": (
            "Without object versioning, overwritten or deleted objects cannot be "
            "recovered. This is a finding where the data requires recoverability."
        ),
        "note": "Versioning underpins recovery from ransomware and accidental deletion.",
    },
    "Snapshot encryption at rest": {
        "controls": ["CP-09d", "CP-09(08)", "SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "An unencrypted snapshot exposes the data of the source volume at rest. "
            "This is a finding if the source volume contains Federal data or sensitive "
            "metadata."
        ),
        "note": "A snapshot inherits the encryption state of the volume it was taken from.",
    },
    "Cluster encryption at rest": {
        "controls": ["AC-17(02)", "CP-09(01)", "SC-08", "SC-08(01)", "SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "If the cluster Encrypted value is not True, the cluster is not encrypted at "
            "rest and this is a finding."
        ),
        "note": (
            "For Redshift, also confirm the cluster parameters require_ssl and "
            "use_fips_ssl are set to true and in-sync to protect data in transit."
        ),
    },
    "File system encryption at rest": {
        "controls": ["SC-13b", "SC-28", "SC-28(01)", "SI-07a"],
        "rationale": (
            "If encryption is not enabled or no KmsKeyId is associated, the file system "
            "is not encrypted at rest and this is a finding."
        ),
        "note": "Confirm both that encryption is true and that a KmsKeyId is present.",
    },
    "File system not publicly accessible": {
        "controls": ["AC-03", "AC-04", "SC-07a"],
        "rationale": (
            "A file system policy open to all principals allows unauthorized access to "
            "stored data and is a finding."
        ),
        "note": "Check the file system resource policy for a wildcard principal.",
    },
    "KMS-managed encryption": {
        "controls": ["SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "If the resource is not encrypted with a KMS key, key material is not under "
            "managed lifecycle control. This is a finding where KMS-managed encryption is required."
        ),
        "note": "Confirm whether the SSP requires customer-managed vs provider-managed keys.",
    },
    "SSL/TLS required": {
        "controls": ["SC-08", "SC-08(01)", "SC-13b", "AC-17(02)"],
        "rationale": (
            "If the datastore does not require SSL/TLS for connections, data can be "
            "transmitted in cleartext. This is a finding."
        ),
        "note": "For Redshift/RDS confirm require_ssl (and use_fips_ssl where applicable).",
    },
    "No public database access": {
        "controls": ["AC-03", "AC-04", "SC-07a", "SC-07(03)"],
        "rationale": (
            "A database endpoint reachable from the public internet is a finding unless "
            "explicitly required and protected by compensating controls."
        ),
        "note": "Prefer private connectivity (VPC/private endpoint) over public exposure.",
    },

    "Redshift requires FIPS SSL": {
        "controls": ["AC-17(02)", "SC-08", "SC-08(01)", "SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "For a Redshift cluster the parameters require_ssl and use_fips_ssl must both "
            "be true so that connections use FIPS-validated TLS. If either is not true, "
            "data in transit is not protected with FIPS cryptography and this is a finding."
        ),
        "note": "Both parameters must be set to true and in-sync on the cluster parameter group.",
    },
    "FSx file system encryption at rest": {
        "controls": ["SC-08(01)", "SC-13b", "SC-28", "SC-28(01)", "SI-07a"],
        "rationale": (
            "An FSx file system without a KmsKeyId is not encrypted at rest, exposing its "
            "data. This is a finding if the file system contains Federal or sensitive data."
        ),
        "note": (
            "FSx for Windows encrypts in transit via SMB by default; NetApp ONTAP requires "
            "encryption to be enabled per SVM; Lustre/OpenZFS encrypt in transit from "
            "supported EC2 instances."
        ),
    },
    "Instance Connect Endpoint uses FIPS": {
        "controls": ["AC-17a", "AC-04", "SC-07a", "SC-08(01)", "SC-13b"],
        "rationale": (
            "An EC2 Instance Connect Endpoint should expose a FipsDnsName so administrative "
            "connections traverse a FIPS-validated endpoint. A missing FipsDnsName is a "
            "finding for FIPS-required environments."
        ),
        "note": (
            "Also confirm the endpoint has an associated SecurityGroupId, VpcId (SC-3), and "
            "SubnetId (SC-7); it enables private access without bastion hosts."
        ),
    },
    "Load balancer access logging enabled": {
        "controls": ["AC-04", "SC-07(04)(c)", "SI-04(10)", "AU-02", "AU-03"],
        "rationale": (
            "If access_logs.s3.enabled is not true on a load balancer, request-level "
            "traffic is not recorded for audit or investigation. This is a finding."
        ),
        "note": "Access logs should be delivered to a restricted, access-controlled S3 bucket.",
    },
    "HTTPS listener enforces TLS 1.2+ (FIPS policy)": {
        "controls": ["AC-17(02)", "SC-08", "SC-08(01)", "SC-13b"],
        "rationale": (
            "An HTTPS listener whose security policy permits TLS 1.0 or 1.1 allows weak, "
            "deprecated transport encryption. Any listener allowing below TLS 1.2 is a finding."
        ),
        "note": (
            "FIPS security policies differ from standard TLS policies; the CSP must use a "
            "FIPS policy (TLS 1.2+) to leverage the validated cryptographic module."
        ),
    },

    "Key Vault RBAC authorization enabled": {
        "controls": ["AC-03", "AC-06", "AC-06(01)"],
        "rationale": (
            "A Key Vault using legacy access policies grants coarse, hard-to-audit permissions. "
            "Azure RBAC authorization provides granular, centrally-managed least-privilege access; "
            "using access policies instead is a finding to remediate."
        ),
        "note": "Enable RBAC authorization on the vault and remove legacy access policies.",
    },
    "Storage account infrastructure encryption": {
        "controls": ["SC-28", "SC-28(01)", "SC-13b"],
        "rationale": (
            "Infrastructure encryption adds a second, independent layer of encryption at rest. "
            "For data requiring defense-in-depth, its absence is a finding."
        ),
        "note": "Must be enabled at storage-account creation; cannot be added afterward.",
    },
    "Storage account shared-key access disabled": {
        "controls": ["AC-03", "AC-06", "IA-02"],
        "rationale": (
            "Shared-key (account key) access provides full, non-identity-based access to the "
            "storage account and cannot be scoped or easily rotated. Allowing shared-key access "
            "is a finding — prefer Microsoft Entra (Azure AD) authorization."
        ),
        "note": "Disable shared-key access and use Entra ID role-based access.",
    },
    "Metric alert rules enabled": {
        "controls": ["SI-04", "SI-04(02)", "AU-06"],
        "rationale": (
            "Without enabled metric alert rules, resource-level anomalies do not trigger "
            "notification. Absence of enabled metric alerts is a finding."
        ),
        "note": "Pair metric alerts with an action group that routes to responders.",
    },
    "GKE application-layer secrets encryption": {
        "controls": ["SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "Without application-layer secrets encryption, Kubernetes secrets are stored in etcd "
            "protected only by Google-managed disk encryption. Not encrypting secrets with a "
            "customer-managed KMS key is a finding."
        ),
        "note": "Enable database encryption (ENCRYPTED) with a Cloud KMS key on the cluster.",
    },
    "Alert policies have notification channels": {
        "controls": ["IR-06", "IR-06(01)", "SI-04(05)", "AU-06"],
        "rationale": (
            "An alerting policy with no notification channel fires but reaches no one. Any policy "
            "without a channel is a finding — alerts must route to responders."
        ),
        "note": "Attach verified notification channels to every alerting policy.",
    },
    "No default VPC network": {
        "controls": ["CM-07b", "SC-07a", "SC-07(05)"],
        "rationale": (
            "The auto-created default VPC network ships with permissive firewall rules "
            "(allow-internal, allow-ssh/rdp/icmp from anywhere). Using the default network is a "
            "finding — use purpose-built custom networks."
        ),
        "note": "Delete the default network and its default-allow firewall rules.",
    },
    "Backend service uses encrypted protocol": {
        "controls": ["SC-08", "SC-08(01)", "SC-13b"],
        "rationale": (
            "A load-balancer backend service using an unencrypted protocol (HTTP/TCP) carries "
            "traffic to backends in cleartext. Non-TLS backend protocols are a finding for "
            "sensitive traffic."
        ),
        "note": "Use HTTPS/HTTP2/SSL backend protocols for end-to-end encryption.",
    },
    "Scale set spans availability zones": {
        "controls": ["CP-06", "CP-07", "SC-36"],
        "rationale": (
            "A virtual machine scale set not spread across availability zones has no zone-level "
            "resilience; a single zone outage takes the whole set down. For availability-sensitive "
            "workloads this is a finding."
        ),
        "note": "Deploy scale sets as zone-redundant across 2+ zones.",
    },
    "Backup vault soft delete enabled": {
        "controls": ["CP-09", "CP-09(01)", "SI-07"],
        "rationale": (
            "Without soft delete on a Recovery Services vault, deleted backups are permanently and "
            "immediately removed — an attacker (or accident) can destroy recovery points. Soft "
            "delete disabled is a finding (ransomware/deletion resilience)."
        ),
        "note": "Soft delete retains deleted backup data for 14 days, allowing recovery.",
    },
    "Resources are actively protected by backup": {
        "controls": ["CP-09", "CP-09d", "CP-10"],
        "rationale": (
            "A Recovery Services vault with no protected items means nothing is actually being "
            "backed up — the vault exists but provides no recovery capability. This is a finding."
        ),
        "note": "Confirms that resources are registered and actively backed up, not just that a vault exists.",
    },
    "VM deployed across availability zones": {
        "controls": ["CP-06", "CP-07", "SC-36"],
        "rationale": (
            "A VM not pinned to an availability zone has no zone-level resilience; a zone "
            "outage takes it down. For availability-sensitive workloads this is a finding."
        ),
        "note": "Zone redundancy supports contingency-planning availability objectives.",
    },
    "AKS API server authorized IP ranges": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(03)"],
        "rationale": (
            "Without authorized IP ranges, the AKS API server is reachable from any address. "
            "Absence of authorized ranges is a finding — restrict to known administrative CIDRs."
        ),
        "note": "Combine with a private cluster for the strongest control-plane isolation.",
    },
    "GKE master authorized networks enabled": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(03)"],
        "rationale": (
            "Master authorized networks restrict which source ranges can reach the GKE control "
            "plane. Not enabling them leaves the API server broadly reachable — a finding."
        ),
        "note": "Pair with private nodes/endpoint for defense in depth.",
    },
    "GKE enrolled in a release channel": {
        "controls": ["SI-02", "SI-02(02)", "CM-02"],
        "rationale": (
            "A GKE cluster not on a release channel does not receive automatic, tested security "
            "and version upgrades, leaving known vulnerabilities unpatched. This is a finding."
        ),
        "note": "Release channels (Regular/Stable) automate node and control-plane patching.",
    },
    "Integrity monitoring enabled": {
        "controls": ["SI-07", "SI-07(01)", "SI-07(05)"],
        "rationale": (
            "Without Shielded VM integrity monitoring, boot- and kernel-level tampering on the "
            "instance is not detected. This is a finding."
        ),
        "note": "Enable integrity monitoring (with secure boot and vTPM) on the instance.",
    },
    "Instance not using full cloud-platform scope": {
        "controls": ["AC-06", "AC-06(01)", "IA-02"],
        "rationale": (
            "An instance whose service account is granted the cloud-platform scope can call every "
            "Google API, violating least privilege. Full cloud-platform scope is a finding — use "
            "granular scopes or IAM roles instead."
        ),
        "note": "Prefer fine-grained IAM over broad legacy access scopes.",
    },
    "Compute disk CMEK encryption": {
        "controls": ["SC-12", "SC-12(02)", "SC-13b", "SC-28(01)"],
        "rationale": (
            "Where customer-managed keys are required, a persistent disk relying on Google-managed "
            "encryption is a finding because the customer cannot control the key lifecycle."
        ),
        "note": "Configure the disk with a Cloud KMS (CMEK) key.",
    },
    "Key Vault network default-deny": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(05)"],
        "rationale": (
            "A Key Vault whose network ACL default action is not Deny is reachable from any "
            "network. It should default-deny with explicit allow rules / private endpoints; "
            "otherwise this is a finding."
        ),
        "note": "Set network ACL default action to Deny and use private endpoints.",
    },
    "KMS key rotation within 90 days": {
        "controls": ["SC-12", "SC-12(02)", "SC-12(03)", "SC-13b"],
        "rationale": (
            "A Cloud KMS key without an automatic rotation period (or one longer than 90 days) is "
            "not rotated within the required window, extending exposure if compromised. This is a finding."
        ),
        "note": "Set an automatic rotation_period of 90 days or less on ENCRYPT_DECRYPT keys.",
    },
    "Activity log alerts configured": {
        "controls": ["AU-06", "AU-06(01)", "SI-04", "SI-04(02)"],
        "rationale": (
            "Without enabled activity-log alerts, administrative changes (NSG, policy, role, SQL "
            "firewall, etc.) generate no notification. Absence of activity-log alerts is a finding."
        ),
        "note": "The Azure equivalent of the CIS metric-filter alarms — alert on control-plane changes.",
    },
    "Alert action group has a notification receiver": {
        "controls": ["IR-06", "IR-06(01)", "SI-04(05)", "AU-06"],
        "rationale": (
            "An alert with no action group receiver (email/SMS/webhook) fires but reaches no one. "
            "Having no notification receiver is a finding — alerts must be routed to responders."
        ),
        "note": "Wire action groups with at least one active notification receiver.",
    },
    "Disk snapshot schedule configured": {
        "controls": ["CP-09", "CP-09d", "CP-10"],
        "rationale": (
            "Without a snapshot schedule policy, persistent disks are not backed up automatically "
            "and cannot be reliably recovered. This is a finding."
        ),
        "note": "Attach resource-policy snapshot schedules to disks with appropriate retention.",
    },

    # Compute
    "IAM instance profile attached": {
        "controls": ["AC-03", "AC-06", "IA-02", "IA-05"],
        "rationale": (
            "An instance without an IAM role forces the use of static long-lived "
            "credentials for AWS API access. Missing an instance profile is a finding "
            "where the workload calls AWS services."
        ),
        "note": "Instance profiles provide short-lived, automatically rotated credentials.",
    },
    "IMDSv2 required": {
        "controls": ["AC-06", "SC-07a", "SI-04", "AC-04"],
        "rationale": (
            "If IMDSv2 is not required (HttpTokens != required), the instance metadata "
            "service is vulnerable to SSRF-based credential theft. This is a finding."
        ),
        "note": "Set metadata options to require session tokens (IMDSv2) and a low hop limit.",
    },
    "AMI not publicly shared": {
        "controls": ["AC-03", "AC-06", "SC-07a", "CM-02"],
        "rationale": (
            "A publicly shared AMI can expose baked-in secrets, configuration, or "
            "proprietary software to anyone. Public sharing is a finding."
        ),
        "note": "Review LaunchPermission; it should not include the 'all' group.",
    },
    "Dedicated service account": {
        "controls": ["AC-06", "AC-06(01)", "AC-02"],
        "rationale": (
            "Running a VM as the default (over-privileged) service account violates least "
            "privilege. Use of the default compute service account is a finding."
        ),
        "note": "Assign a dedicated service account with only the scopes the workload needs.",
    },
    "Control plane audit logging": {
        "controls": ["AU-02", "AU-03", "AU-12a", "AU-12b"],
        "rationale": (
            "Without control-plane/API audit logging enabled on the cluster, "
            "administrative actions are not recorded and cannot be reviewed. This is a finding."
        ),
        "note": "Enable audit logging for the Kubernetes API server / control plane.",
    },
    "API server not public to 0.0.0.0/0": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(03)", "SC-07(05)"],
        "rationale": (
            "A Kubernetes API server reachable from 0.0.0.0/0 exposes the cluster control "
            "plane to the internet. This is a finding unless restricted to authorized CIDRs."
        ),
        "note": "Use authorized networks / a private endpoint to limit API server access.",
    },
    "Secrets envelope encryption (KMS)": {
        "controls": ["SC-12", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "Without envelope encryption of Kubernetes secrets with a KMS key, secrets are "
            "stored only base64-encoded in etcd. This is a finding."
        ),
        "note": "Enable application-layer secrets encryption with a customer-managed key.",
    },
    "Private nodes enabled": {
        "controls": ["SC-07a", "SC-07c", "SC-07(05)", "AC-04"],
        "rationale": (
            "Cluster nodes with public IP addresses increase attack surface. If private "
            "nodes are not enabled, this is a finding."
        ),
        "note": "Private nodes reach the internet via NAT rather than public IPs.",
    },
    "Workload Identity enabled": {
        "controls": ["AC-06", "IA-02", "IA-05"],
        "rationale": (
            "Without Workload Identity, pods rely on node service account keys, which are "
            "broad and long-lived. Not enabling Workload Identity is a finding."
        ),
        "note": "Workload Identity binds Kubernetes service accounts to cloud IAM securely.",
    },
    "Network policy enabled": {
        "controls": ["AC-04", "SC-07a", "SC-07(05)", "SC-07(12)"],
        "rationale": (
            "Without network policy, all pods can communicate freely, defeating "
            "segmentation. Absence of network policy enforcement is a finding."
        ),
        "note": "Network policies provide intra-cluster east-west traffic controls.",
    },
    "Legacy ABAC disabled": {
        "controls": ["AC-03", "AC-06"],
        "rationale": (
            "Legacy ABAC authorization is coarse and hard to audit; it should be disabled "
            "in favor of RBAC. If ABAC is enabled, this is a finding."
        ),
        "note": "RBAC should be the sole authorization mode for the cluster.",
    },
    "RBAC enabled": {
        "controls": ["AC-03", "AC-06", "AC-02"],
        "rationale": (
            "Without RBAC, access to Kubernetes resources cannot be granted on a least-"
            "privilege basis. RBAC not being enabled is a finding."
        ),
        "note": "RBAC is required to scope cluster permissions to roles.",
    },
    "Private cluster enabled": {
        "controls": ["SC-07a", "SC-07c", "SC-07(05)", "AC-04"],
        "rationale": (
            "A cluster with a public control plane/nodes exposes management surfaces to "
            "the internet. If the cluster is not private, this is a finding."
        ),
        "note": "Private clusters keep the API server and nodes off the public internet.",
    },
    "X-Ray active tracing": {
        "controls": ["AU-02", "AU-12", "SI-04"],
        "rationale": (
            "Without active tracing, request-level telemetry needed to investigate "
            "anomalies is not captured. This is a finding where the SSP relies on tracing."
        ),
        "note": "Applies to functions/services where distributed tracing is part of monitoring.",
    },
    "Function not publicly invokable": {
        "controls": ["AC-03", "AC-04", "SC-07a", "AC-06"],
        "rationale": (
            "A function resource policy allowing all principals to invoke it exposes the "
            "function publicly. This is a finding unless intentionally public."
        ),
        "note": "Review the function's resource policy for a wildcard principal.",
    },
    "Function URL requires auth": {
        "controls": ["AC-03", "IA-02", "SC-07a"],
        "rationale": (
            "A function URL with AuthType NONE is anonymously invokable over the internet. "
            "This is a finding unless the endpoint is intentionally public."
        ),
        "note": "Set the function URL AuthType to AWS_IAM unless public access is required.",
    },
    "Customer-managed disk encryption": {
        "controls": ["SC-12", "SC-12(02)", "SC-13b", "SC-28(01)"],
        "rationale": (
            "Where customer-managed keys are required, a disk encrypted only with a "
            "provider default key is a finding because the customer cannot manage the key."
        ),
        "note": "Applies where the SSP commits to CMEK/CMK disk encryption.",
    },
    "Shielded VM enabled": {
        "controls": ["SI-07", "SI-07(01)", "SI-07(05)", "SC-51"],
        "rationale": (
            "Without Shielded VM (secure boot, vTPM, integrity monitoring), the VM is not "
            "protected against boot- and kernel-level tampering. This is a finding."
        ),
        "note": "Enable secure boot, vTPM, and integrity monitoring on the instance.",
    },
    "OS Login enabled": {
        "controls": ["AC-02", "AC-03", "IA-02", "AU-02"],
        "rationale": (
            "Without OS Login, SSH access is managed by instance metadata keys rather than "
            "centralized IAM, weakening account management and auditability. This is a finding."
        ),
        "note": "OS Login ties Linux SSH access to IAM identities and central logging.",
    },
    "Block project-wide SSH keys": {
        "controls": ["AC-06", "AC-03", "IA-05"],
        "rationale": (
            "If project-wide SSH keys are not blocked at the instance, broad keys grant "
            "access beyond least privilege. This is a finding."
        ),
        "note": "Set block-project-ssh-keys=true so only instance-level keys apply.",
    },
    "Managed identity assigned": {
        "controls": ["AC-06", "IA-02", "IA-05"],
        "rationale": (
            "A VM without a managed identity must use static credentials for cloud API "
            "access. Missing a managed identity is a finding where the workload calls Azure services."
        ),
        "note": "Managed identities provide credential-free, automatically rotated auth.",
    },

    # Logging
    "CloudTrail actively logging": {
        "controls": ["AU-02", "AU-03", "AU-12a", "AU-12b"],
        "rationale": (
            "If a trail is not actively logging (IsLogging false), API activity is not "
            "recorded and cannot be reviewed. This is a finding."
        ),
        "note": "At least one multi-region trail should be logging all management events.",
    },
    "Log file validation enabled": {
        "controls": ["AU-09", "AU-09(03)", "SI-07", "SI-07(01)"],
        "rationale": (
            "Without log file validation, tampering with audit logs cannot be detected. "
            "This is a finding."
        ),
        "note": "Log file validation produces signed digests to prove log integrity.",
    },
    "Multi-region trail": {
        "controls": ["AU-12", "AU-12b", "AU-02"],
        "rationale": (
            "A single-region trail misses activity in other regions, leaving audit blind "
            "spots. If no multi-region trail exists, this is a finding."
        ),
        "note": "A multi-region trail captures events across all enabled regions.",
    },
    "Trail logs encrypted with KMS": {
        "controls": ["AU-09", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "If trail logs are not encrypted with a KMS key, sensitive audit data is "
            "stored without managed key protection. This is a finding."
        ),
        "note": "Encrypt trail delivery with a KMS key restricted to the audit team.",
    },
    "Trail integrated with CloudWatch Logs": {
        "controls": ["AU-06", "AU-06(01)", "SI-04", "IR-05"],
        "rationale": (
            "Without CloudWatch Logs integration, near-real-time alerting on audit events "
            "(e.g. CIS metric-filter alarms) is not possible. This is a finding."
        ),
        "note": "CloudWatch integration enables the CIS 4.x metric-filter alarms.",
    },
    "Log retention >= 1 year": {
        "controls": ["AU-11", "AU-04", "AU-09"],
        "rationale": (
            "Audit records must be retained for at least one year (with 90 days "
            "immediately available) under the FedRAMP baseline. Shorter retention is a finding."
        ),
        "note": "Confirm both online availability (90 days) and total retention (1 year).",
    },
    "AWS Config recording": {
        "controls": ["CM-02", "CM-08", "CM-08(01)", "CA-07"],
        "rationale": (
            "If AWS Config is not recording, configuration changes are not tracked and "
            "drift cannot be detected. This is a finding."
        ),
        "note": "Config underpins configuration change history and continuous monitoring.",
    },
    "Log sink enabled": {
        "controls": ["AU-02", "AU-03", "AU-12a", "AU-06"],
        "rationale": (
            "Without an export log sink, logs are not durably aggregated for retention and "
            "review. Absence of a sink is a finding."
        ),
        "note": "Sinks should route logs to durable, access-controlled storage.",
    },
    "Subscription diagnostic logging": {
        "controls": ["AU-02", "AU-03", "AU-12a", "AU-06"],
        "rationale": (
            "Without subscription-level diagnostic/activity logging, administrative "
            "operations are not captured. This is a finding."
        ),
        "note": "Route activity logs to a Log Analytics workspace or storage for retention.",
    },

    # Encryption
    "Automatic key rotation enabled": {
        "controls": ["SC-12", "SC-12(02)", "SC-12(03)", "SC-13b"],
        "rationale": (
            "If automatic key rotation is not enabled for a customer-managed key, key "
            "material is not periodically rotated, extending exposure if compromised. This "
            "is a finding."
        ),
        "note": "Confirm the CSP's documented rotation period for customer-managed keys.",
    },
    "Key is enabled": {
        "controls": ["SC-12", "SC-12(01)"],
        "rationale": (
            "A disabled or pending-deletion key backing active data can render that data "
            "unrecoverable. A key in a non-enabled state protecting live data is a finding."
        ),
        "note": "Correlate key state with the resources that depend on it.",
    },
    "Key policy not open to all principals": {
        "controls": ["AC-06", "AC-03", "SC-12", "SC-12(01)"],
        "rationale": (
            "A key policy granting use to all principals (Principal:\"*\") lets anyone "
            "with the key ARN use it, undermining encryption. This is a finding."
        ),
        "note": "Key policies should grant use only to specific, least-privilege principals.",
    },
    "Soft delete enabled": {
        "controls": ["CP-09", "CP-10", "SC-12"],
        "rationale": (
            "Without soft delete, a deleted key vault object cannot be recovered, risking "
            "permanent data loss. This is a finding."
        ),
        "note": "Soft delete allows recovery of deleted keys, secrets, and certificates.",
    },
    "Purge protection enabled": {
        "controls": ["SC-12", "CP-09", "SI-07"],
        "rationale": (
            "Without purge protection, a soft-deleted vault object can be permanently "
            "purged before its retention expires, defeating recovery. This is a finding."
        ),
        "note": "Purge protection prevents early permanent deletion during the retention window.",
    },
    "Certificate not near expiry": {
        "controls": ["SC-12", "SC-17", "SC-13b"],
        "rationale": (
            "A certificate at or near expiry risks an outage or a fallback to insecure "
            "transport. A certificate near expiry is a finding to remediate before lapse."
        ),
        "note": "Track renewal ahead of expiry; automate renewal where possible.",
    },
    "Secret rotation enabled": {
        "controls": ["IA-05", "IA-05(01)", "SC-12"],
        "rationale": (
            "A secret without automatic rotation is a long-lived static credential, "
            "increasing exposure if leaked. This is a finding."
        ),
        "note": "Enable managed rotation on the appropriate schedule for the secret type.",
    },
    "Secret not publicly accessible": {
        "controls": ["AC-03", "AC-06", "SC-12"],
        "rationale": (
            "A secret whose resource policy grants all principals access exposes "
            "credentials broadly. This is a finding."
        ),
        "note": "Review the secret's resource policy for a wildcard principal.",
    },

    # Monitoring
    "Threat detection enabled": {
        "controls": ["SI-04", "SI-04(02)", "SI-04(04)", "RA-05"],
        "rationale": (
            "Without a threat-detection service enabled (GuardDuty/Defender/SCC), "
            "malicious activity is not detected. This is a finding."
        ),
        "note": "Confirm the detection service is enabled across all accounts/regions in scope.",
    },
    "Monitoring alarms configured": {
        "controls": ["SI-04", "SI-04(02)", "AU-06", "IR-05"],
        "rationale": (
            "Without configured alarms, anomalous conditions do not trigger notification "
            "or response. Absence of monitoring alarms is a finding."
        ),
        "note": "Alarms should cover the CIS metric filters and CSP-defined conditions.",
    },
    "Sensitive data discovery enabled": {
        "controls": ["SI-04", "RA-05", "AC-04"],
        "rationale": (
            "Without sensitive-data discovery (e.g. Macie), unmanaged exposure of "
            "sensitive data in storage is not detected. This is a finding where the SSP "
            "relies on it."
        ),
        "note": "Applies where data discovery/classification is part of the monitoring strategy.",
    },
    "Topic not publicly accessible": {
        "controls": ["AC-03", "AC-06", "SC-07a"],
        "rationale": (
            "An SNS topic policy granting all principals publish/subscribe exposes the "
            "messaging channel publicly. This is a finding."
        ),
        "note": "Review the topic policy for a wildcard principal without conditions.",
    },
    "Queue not publicly accessible": {
        "controls": ["AC-03", "AC-06", "SC-07a"],
        "rationale": (
            "An SQS queue policy granting all principals access exposes queued messages. "
            "This is a finding."
        ),
        "note": "Review the queue policy for a wildcard principal without conditions.",
    },
    "Queue encryption at rest": {
        "controls": ["SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "An SQS queue without server-side encryption stores message data unencrypted "
            "at rest. This is a finding where messages contain sensitive data."
        ),
        "note": "Enable SSE-SQS or SSE-KMS on the queue.",
    },
    "Monitoring alerts configured": {
        "controls": ["SI-04", "SI-04(02)", "AU-06", "IR-05"],
        "rationale": (
            "Without configured alert rules, security-relevant conditions generate no "
            "notification. Absence of alerting is a finding."
        ),
        "note": "Confirm alert rules and action groups route to the response team.",
    },
    "Defender plan on Standard tier": {
        "controls": ["RA-05", "SI-04", "SI-04(02)"],
        "rationale": (
            "Microsoft Defender for Cloud on the Free tier lacks the workload protections "
            "of the Standard tier. If in-scope plans are not Standard, this is a finding."
        ),
        "note": "Enable Defender Standard plans for the resource types in scope.",
    },

    # Vulnerability
    "Image scan on push": {
        "controls": ["RA-05", "RA-05(02)", "SI-02", "SI-03"],
        "rationale": (
            "If scan-on-push is disabled for a container repository, images with known "
            "vulnerabilities can be stored and deployed undetected. This is a finding."
        ),
        "note": "Enable scan-on-push and review findings against the CSP's remediation SLAs.",
    },
    "Repository not publicly accessible": {
        "controls": ["AC-03", "AC-06", "SC-07a"],
        "rationale": (
            "A container repository policy granting all principals access can expose "
            "images (and any embedded secrets). This is a finding."
        ),
        "note": "Review the repository policy for a wildcard principal.",
    },
    "No missing patches": {
        "controls": ["SI-02", "SI-02(02)", "RA-05", "RA-05(02)"],
        "rationale": (
            "Instances reporting missing patches / non-compliant patch state carry known "
            "vulnerabilities. This is a finding against the CSP's remediation timelines."
        ),
        "note": "Correlate missing patches with severity and the required remediation SLA.",
    },
    "Defender secure score >= 50%": {
        "controls": ["CA-02", "CA-07", "RA-05", "SI-04"],
        "rationale": (
            "A low secure score indicates many unaddressed recommendations across the "
            "environment. A score below the threshold is a finding to drive remediation."
        ),
        "note": "Secure score is a posture indicator, not a pass/fail control by itself.",
    },

    # Backup
    "Backup plans configured": {
        "controls": ["CP-09", "CP-09d", "CP-10"],
        "rationale": (
            "Without a backup plan, resources are not backed up on a defined schedule and "
            "cannot be reliably recovered. This is a finding."
        ),
        "note": "Confirm the plan's schedule and retention meet the CSP's RPO/RTO.",
    },
    "Automated backups enabled": {
        "controls": ["CP-09", "CP-09(01)", "CP-10"],
        "rationale": (
            "If automated backups are disabled or the retention period is zero, recovery "
            "points are not being created. This is a finding."
        ),
        "note": "Confirm the backup retention period meets the CSP's recovery requirements.",
    },
    "Point-in-time recovery enabled": {
        "controls": ["CP-09", "CP-09(01)", "CP-10", "CP-10(02)"],
        "rationale": (
            "Without point-in-time recovery, the resource can only be restored to coarse "
            "backup points, increasing potential data loss. This is a finding where PITR "
            "is required."
        ),
        "note": "PITR enables restore to any moment within the retention window.",
    },
    "Backup configured": {
        "controls": ["CP-09", "CP-09d", "CP-10"],
        "rationale": (
            "If the resource has no backup configured, it cannot be recovered after loss "
            "or corruption. This is a finding."
        ),
        "note": "Confirm the resource is associated with a backup plan/vault and schedule.",
    },

    "Root account usage alarm": {
        "controls": ["AU-06", "AU-06(01)", "SI-04(02)", "AC-06(09)"],
        "rationale": (
            "CIS 4.3 requires a metric filter and alarm for use of the root account. "
            "Without it, root usage is not alerted on in real time. This is a finding."
        ),
        "note": "Root usage should be rare and always alerted; correlate with change tickets.",
    },
    "Unauthorized API calls alarm": {
        "controls": ["AU-06", "AU-06(01)", "SI-04(02)", "AC-07"],
        "rationale": (
            "CIS 4.4 requires a metric filter and alarm for unauthorized API calls. "
            "Without it, probing and access-denied activity is not surfaced. This is a finding."
        ),
        "note": "A spike in unauthorized calls can indicate credential misuse or reconnaissance.",
    },
    "Console sign-in without MFA alarm": {
        "controls": ["AU-06", "AU-06(01)", "SI-04(02)", "IA-02(01)"],
        "rationale": (
            "CIS 4.5 requires a metric filter and alarm for console sign-in without MFA. "
            "Without it, non-MFA logins go unnoticed. This is a finding."
        ),
        "note": "Any console sign-in without MFA warrants investigation.",
    },
    "IAM policy change alarm": {
        "controls": ["AU-06", "AU-06(01)", "SI-04(02)", "CM-03"],
        "rationale": (
            "CIS 4.6 requires a metric filter and alarm for IAM policy changes. Without "
            "it, privilege changes are not alerted on. This is a finding."
        ),
        "note": "Correlate IAM policy-change alarms with approved change requests.",
    },
    "No active high/critical Security Hub findings": {
        "controls": ["RA-05", "RA-05(02)", "SI-02", "CA-07"],
        "rationale": (
            "An active high or critical Security Hub finding represents an unremediated "
            "security issue. This is a finding to be tracked to closure per the CSP's SLAs."
        ),
        "note": "Triage against the POA&M and the required remediation timeline by severity.",
    },
    "No active high/critical SCC findings": {
        "controls": ["RA-05", "RA-05(02)", "SI-02", "CA-07"],
        "rationale": (
            "An active high or critical Security Command Center finding represents an "
            "unremediated issue. This is a finding to be tracked to closure per the CSP's SLAs."
        ),
        "note": "Triage against the POA&M and the required remediation timeline by severity.",
    },
    "No open critical/high vulnerabilities": {
        "controls": ["RA-05", "RA-05(02)", "SI-02", "SI-02(02)"],
        "rationale": (
            "An open critical or high vulnerability (e.g. from Inspector) is a known "
            "exploitable weakness. This is a finding against the CSP's remediation SLAs."
        ),
        "note": "Confirm remediation timelines: 30 days (high) / 15 days (critical) baseline.",
    },
    "Defender assessments healthy": {
        "controls": ["RA-05", "CA-07", "SI-02"],
        "rationale": (
            "An unhealthy Defender assessment indicates a failed security recommendation "
            "on a resource. This is a finding to remediate."
        ),
        "note": "Review the specific assessment and its remediation steps.",
    },
    "No active high/critical security alerts": {
        "controls": ["IR-04", "IR-05", "SI-04", "SI-04(02)"],
        "rationale": (
            "An active high or critical security alert indicates in-progress or detected "
            "malicious activity requiring response. This is a finding until investigated "
            "and resolved."
        ),
        "note": "Drive to incident-response handling; alerts should not remain open unaddressed.",
    },
    "Automated backups >= 7 days": {
        "controls": ["CP-09", "CP-09(01)", "CP-10"],
        "rationale": (
            "A backup retention period shorter than 7 days limits recovery options after "
            "an incident discovered late. Retention below 7 days is a finding unless the "
            "CSP documents a shorter RPO."
        ),
        "note": "Confirm the retention period against the CSP's documented recovery objectives.",
    },

    # AI / Bedrock
    "Bedrock model invocation logging enabled": {
        "controls": ["AU-02", "AU-03", "AU-12a", "AU-12b", "SI-04"],
        "rationale": (
            "If Amazon Bedrock model invocation logging is not configured to deliver to "
            "CloudWatch and/or S3, there is no audit record of the prompts sent to and "
            "completions returned by foundation models. This is a finding — AI usage must "
            "be auditable."
        ),
        "note": (
            "Invocation logging captures text, image, and embedding data delivery; confirm "
            "the log destination is retained and access-controlled like other audit data."
        ),
    },
    "Bedrock guardrail configured": {
        "controls": ["SI-10", "SI-04", "AC-04", "CM-07b"],
        "rationale": (
            "Without a Bedrock guardrail, model input and output are not filtered for "
            "prohibited content, prompt-injection, or sensitive-data leakage. Having no "
            "guardrail is a finding where AI outputs are used in the system boundary."
        ),
        "note": (
            "Guardrails enforce content filters, denied topics, word filters, and sensitive-"
            "information (PII) redaction on prompts and responses."
        ),
    },
    "Bedrock custom model encrypted with CMK": {
        "controls": ["SC-12", "SC-12(02)", "SC-13b", "SC-28", "SC-28(01)"],
        "rationale": (
            "A Bedrock custom (fine-tuned) model without a customer-managed KMS key "
            "(modelKmsKeyArn) is encrypted only with an AWS-owned key, so the customer "
            "cannot manage the key protecting model artifacts that may embed sensitive "
            "training data. This is a finding where CMK encryption is required."
        ),
        "note": "Custom model artifacts can encode characteristics of the fine-tuning data.",
    },

    # Host (OS)
    "FIPS mode enabled": {
        "controls": ["SC-13b", "SC-28", "SC-28(01)", "SC-08", "SC-08(01)"],
        "rationale": (
            "If the kernel is not running in FIPS mode (fips_enabled=0 or the FIPS kernel "
            "is not installed), cryptographic modules do not operate in FIPS mode. This is "
            "a finding for FedRAMP systems."
        ),
        "note": (
            "Multiple checks can confirm FIPS (fips-mode-setup --check, crypto policy, "
            "/proc/sys/crypto/fips_enabled). One succeeding is sufficient evidence."
        ),
    },
    "System crypto policy is FIPS": {
        "controls": ["SC-13b", "SC-08", "SC-08(01)"],
        "rationale": (
            "If the system-wide crypto policy is not FIPS or FIPS:OSPP, applications may "
            "negotiate non-FIPS algorithms. Any other policy is a finding."
        ),
        "note": "Verified via 'update-crypto-policies --show' on RHEL-family systems.",
    },
    "Password hashing uses SHA512": {
        "controls": ["IA-05", "IA-05(01)", "SC-13b"],
        "rationale": (
            "If ENCRYPT_METHOD in /etc/login.defs is not SHA512, local password hashes may "
            "use a weaker algorithm. Any value other than SHA512 is a finding."
        ),
        "note": "Applies to Debian/Ubuntu-family systems.",
    },
    "SSH initializes in FIPS mode": {
        "controls": ["SC-13b", "SC-08", "SC-08(01)"],
        "rationale": (
            "If an SSH connection does not report 'FIPS mode initialized', SSH is not using "
            "the FIPS-validated cryptographic module. This is a finding."
        ),
        "note": "Also confirm ssh -Q ciphers/macs/kex list only approved algorithms.",
    },
    "SSH ciphers restricted to approved set": {
        "controls": ["SC-13b", "SC-08", "SC-08(01)", "AC-17(02)"],
        "rationale": (
            "If SSH is configured to offer non-approved ciphers (e.g. CBC-mode or "
            "arcfour), sessions can negotiate weak encryption. Any cipher outside the "
            "approved AES-GCM/AES-CTR set is a finding."
        ),
        "note": (
            "Approved: aes256-gcm, aes128-gcm, aes256/192/128-ctr. Verified from the "
            "effective sshd configuration (sshd -T) or the Ciphers directive."
        ),
    },
    "SSH MACs restricted to approved set": {
        "controls": ["SC-13b", "SC-08", "SC-08(01)"],
        "rationale": (
            "If SSH offers non-approved MAC algorithms (e.g. hmac-sha1, hmac-md5, "
            "umac-64), message integrity can rely on weak/deprecated hashing. Any MAC "
            "outside the approved HMAC-SHA2 set is a finding."
        ),
        "note": "Approved: hmac-sha2-256/512 and their -etm@openssh.com variants.",
    },
    "SSH key exchange restricted to approved set": {
        "controls": ["SC-13b", "SC-12", "SC-08(01)"],
        "rationale": (
            "If SSH offers non-approved key-exchange algorithms (e.g. "
            "diffie-hellman-group1-sha1 or group14-sha1), the session key can be "
            "established with weak parameters. Any KEX outside the approved set is a finding."
        ),
        "note": (
            "Approved: ecdh-sha2-nistp256/384/521, diffie-hellman-group-exchange-sha256, "
            "and diffie-hellman-group14-sha256/group16-sha512/group18-sha512."
        ),
    },
    "SSH key signatures restricted to approved set": {
        "controls": ["SC-13b", "SC-12", "IA-05"],
        "rationale": (
            "If SSH accepts non-approved public-key signature algorithms (e.g. ssh-rsa with "
            "SHA-1, or ssh-dss), authentication can rely on deprecated signatures. Any "
            "key-signature algorithm outside the approved CAVP set (RSA-SHA2, ECDSA) is a finding."
        ),
        "note": (
            "Approved: rsa-sha2-256/512 and ecdsa-sha2-nistp256/384/521 (and their cert "
            "variants). Verified from PubkeyAcceptedAlgorithms in the effective sshd config."
        ),
    },
    "Cryptographic module version current": {
        "controls": ["SC-13b", "SI-02"],
        "rationale": (
            "The FIPS module and kernel crypto API (libkcapi) versions should be the current "
            "stable releases. Out-of-date cryptographic components may carry known weaknesses."
        ),
        "note": (
            "Collected as evidence (fips_version, libkcapi) for assessor review against the "
            "vendor's current stable version — no deterministic verdict without that reference."
        ),
    },
    "Chrony drift correction configured": {
        "controls": ["SC-45", "SC-45(01)"],
        "rationale": (
            "The chrony makestep directive controls how the clock is stepped to correct drift. "
            "The recommended setting is '1 -1'; a different or missing value can leave the "
            "system clock drifting, undermining trustworthy log timestamps."
        ),
        "note": "Reference: chrony makestep should be '1 -1' per the chrony documentation.",
    },
    "Time source is authorized": {
        "controls": ["SC-45", "SC-45(01)", "AU-08(01)"],
        "rationale": (
            "The system must synchronize time only from authorized time servers. A source "
            "outside the CSP's approved list is a finding."
        ),
        "note": (
            "chrony sources/tracking collected as evidence for assessor review against the "
            "CSP's documented authorized time servers."
        ),
    },
    "Concurrent sessions limited (<=3)": {
        "controls": ["AC-10"],
        "rationale": (
            "If maxlogins is missing, commented out, or greater than 3 for a domain, the "
            "number of concurrent sessions is not limited as required. This is a finding."
        ),
        "note": "Set via 'maxlogins' in /etc/security/limits.conf or limits.d.",
    },
    "SSH idle session timeout configured": {
        "controls": ["AC-12", "SC-10", "MA-04e"],
        "rationale": (
            "If ClientAliveInterval is not <=600 and ClientAliveCountMax is not <=1, idle "
            "SSH sessions are not terminated within the required window. This is a finding."
        ),
        "note": "Timeout in seconds = ClientAliveInterval x ClientAliveCountMax.",
    },
    "No orphaned/unused packages": {
        "controls": ["CM-07b", "CM-07(01)(b)", "CM-08"],
        "rationale": (
            "Orphaned/leaf packages (not required by anything else) are unused software that "
            "expands the attack surface and violates least functionality. Their presence, or "
            "failure to configure automatic removal of unused dependencies, is a finding."
        ),
        "note": (
            "RHEL: package-cleanup --leaves lists orphaned packages. Ubuntu: APT "
            "Remove-Unused-Dependencies should be enabled in apt.conf.d."
        ),
    },
    "Nitro/ENA data-in-transit encryption": {
        "controls": ["SC-08", "SC-08(01)", "SC-13", "SC-28", "SC-28(01)"],
        "rationale": (
            "On AWS Nitro instances the ENA driver provides transparent encryption of traffic "
            "between instances. If the primary interface uses a driver other than 'ena' (e.g. "
            "'vif'), Nitro is not configured and host-to-host traffic is not encrypted in "
            "transit — a finding for Nitro-based systems."
        ),
        "note": (
            "Confirmed via 'modinfo ena' and 'ethtool -i <iface>' (driver: ena). Non-AWS hosts "
            "return N/A."
        ),
    },
    "Privileged access restricted to documented roles": {
        "controls": ["AC-03", "AC-05", "AC-06", "AC-06(01)", "AC-06(02)", "AC-06(05)",
                     "AC-06(09)", "AC-06(10)", "AU-09(04)"],
        "rationale": (
            "sudoers configuration and group membership determine who holds administrative "
            "privilege. Access must be restricted to the specific users/groups defined in the "
            "CSP's role-based access model; broader grants are a finding."
        ),
        "note": (
            "Collected as evidence for assessor review — a deterministic verdict requires the "
            "CSP's documented RBAC to compare against."
        ),
    },
    "Security functions/processes running": {
        "controls": ["AC-06(08)", "SC-07(12)", "SC-39", "SI-03a", "SI-04", "SI-06a"],
        "rationale": (
            "The set of running services/processes must include the CSP's defined security "
            "functions (log forwarding, anti-malware, file-integrity monitoring). Absence of "
            "required security tooling is a finding."
        ),
        "note": (
            "Collected as evidence for assessor review — verify the running services against "
            "the CSP's documented security tooling."
        ),
    },
    "Installed software matches allow-list": {
        "controls": ["CM-07b", "CM-07(05)a", "CM-08(03)a", "CM-11c"],
        "rationale": (
            "Installed software must match the organization's allow-list; any package not on "
            "the approved list is a finding (unauthorized software)."
        ),
        "note": (
            "Full package inventory collected as evidence for assessor review against the CSP's "
            "documented software allow-list."
        ),
    },
    "Package signature verification enabled": {
        "controls": ["CM-14", "SI-07(15)"],
        "rationale": (
            "If gpgcheck is not 1 (RHEL) or AllowUnauthenticated is true (Ubuntu), packages "
            "can be installed without verifying their signatures. This is a finding unless an "
            "approved alternate verification process exists."
        ),
        "note": "Confirm gpgcheck in dnf.conf / repo files, or AllowUnauthenticated in apt.conf.d.",
    },
    "Time synchronization service running": {
        "controls": ["SC-45", "SC-45(01)", "AU-08(01)"],
        "rationale": (
            "If no time synchronization service (e.g. chronyd) is running against an "
            "authorized time source, log timestamps cannot be trusted. This is a finding "
            "unless another compliant timing service is in use."
        ),
        "note": "Confirm the source points to an authorized time server and drift is corrected.",
    },
    "NX/DEP memory protection enabled": {
        "controls": ["SI-16"],
        "rationale": (
            "If the CPU 'nx' flag is not present, execute-disable memory protection is not "
            "active, weakening defenses against memory-corruption exploits. This is a finding."
        ),
        "note": "Confirmed via the 'nx' flag in /proc/cpuinfo and dmesg NX protection messages.",
    },
    "ASLR fully enabled": {
        "controls": ["SI-16"],
        "rationale": (
            "If kernel.randomize_va_space is not 2, address space layout randomization is "
            "not fully enabled. Any value other than 2 is a finding."
        ),
        "note": "Full ASLR (value 2) randomizes stack, heap, and mmap base.",
    },
    "Anti-malware / FIM agent running": {
        "controls": ["SI-03", "SI-04", "SI-04(02)", "SI-07", "SI-07(01)"],
        "rationale": (
            "If no malicious-code protection / file-integrity monitoring agent is running, "
            "the host is not protected or monitored for tampering. This is a finding unless "
            "another solution meeting the objective is in use."
        ),
        "note": "Validate detection/quarantine using the EICAR test file where permitted.",
    },
    "Anti-malware blocks EICAR test file": {
        "controls": ["SI-03", "SI-04(02)", "SI-04(05)", "SI-04(12)"],
        "rationale": (
            "A functional test: the harmless EICAR test file is fetched to the host. If the "
            "endpoint anti-malware solution does not block, quarantine, or alert on it and "
            "the file persists, malicious-code protection is not effective. This is a finding."
        ),
        "note": (
            "Opt-in, intrusive check (run with --eicar-test). To also exercise file-integrity "
            "monitoring, an assessor may manually copy the file into a protected directory "
            "(e.g. /etc) and confirm the FIM tool alerts."
        ),
    },
    "DNSSEC validation performed by resolver": {
        "controls": ["SC-21"],
        "rationale": (
            "If the resolver does not return SERVFAIL for a deliberately bad signature (and "
            "NOERROR for a good one), it is not validating DNSSEC. This is a finding."
        ),
        "note": "Tested against the public sigfail/sigok DNSSEC test domains.",
    },
    "Weak TLS versions disabled (TLS 1.0/1.1)": {
        "controls": ["SC-08", "SC-08(01)", "SC-13b", "AC-17(02)"],
        "rationale": (
            "If the endpoint accepts TLS 1.0 or TLS 1.1, deprecated protocol versions are "
            "enabled for data in transit. Accepting either is a finding."
        ),
        "note": "Only TLS 1.2 and above using FIPS-validated cryptography should be accepted.",
    },

    # Cross-resource
    "Internet-facing LB protected by WAF": {
        "controls": ["AC-04", "AC-04(21)", "SC-02", "SC-03", "SC-07a", "SC-07c",
                     "SC-07(04)(c)", "SC-08(01)", "SC-13b", "SI-04(10)"],
        "rationale": (
            "An internet-facing load balancer without a WAF and without access logging "
            "leaves the boundary without application-layer inspection or a record of "
            "traffic. Verify access_logs.s3.enabled is true and each HTTPS listener uses "
            "a FIPS security policy allowing only TLS 1.2 or above; TLS 1.0/1.1 is a finding."
        ),
        "note": (
            "FIPS security policies differ from standard TLS policies. The CSP must use a "
            "FIPS policy to leverage the validated cryptographic module."
        ),
    },
    "Public instance not behind an open security group": {
        "controls": ["AC-04", "SC-07a", "SC-07c", "SC-07(03)", "SC-07(05)"],
        "rationale": (
            "A public-IP instance attached to a security group open to 0.0.0.0/0 on "
            "administrative ports is directly reachable and attackable from the internet. "
            "This is a finding."
        ),
        "note": (
            "This cross-resource check joins instance public exposure with security-group "
            "rules; remediate by restricting the group or removing the public IP."
        ),
    },

    # Azure
    "App registration credential rotated within 90 days": {
        "controls": ["IA-05", "IA-05(01)", "AC-02(03)"],
        "rationale": (
            "An Entra app registration password or certificate older than 90 days, or one "
            "nearing expiry, is a long-lived secret that has not been rotated within the "
            "required window. This is a finding."
        ),
        "note": "Prefer certificates with automated rotation, or workload identity, over client secrets.",
    },
    "PIM used for privileged Azure RBAC": {
        "controls": ["AC-06", "AC-06(01)", "AC-02(07)"],
        "rationale": (
            "Standing Owner assignments to users, with no PIM eligibility schedules, leave "
            "permanent privileged access that is not time-bound or approved. This is a finding."
        ),
        "note": "Convert standing Owner/Contributor user assignments to eligible PIM activations.",
    },
    "NSG flow log retention >= 1 year": {
        "controls": ["AU-11", "AU-11(01)"],
        "rationale": (
            "Network Watcher flow logs retained for fewer than 365 days do not meet the "
            "FedRAMP audit-record retention baseline. This is a finding."
        ),
        "note": "Set flow-log retention to 365 days (or 0 for unlimited) on the Network Watcher policy.",
    },
    "Subnet has an NSG attached": {
        "controls": ["SC-07a", "SC-07c", "AC-04", "CM-07"],
        "rationale": (
            "A subnet without an NSG has no subnet-level traffic filter; only NIC rules "
            "(if any) apply. Missing subnet NSGs are a finding."
        ),
        "note": "Associate an NSG with every subnet, including default-deny inbound.",
    },
    "SQL Server Entra-only authentication": {
        "controls": ["IA-02", "IA-05", "AC-02"],
        "rationale": (
            "SQL authentication with local logins bypasses Entra MFA, Conditional Access, "
            "and centralized identity. Entra-only authentication not enabled is a finding."
        ),
        "note": "Enable Azure AD-only authentication and retire SQL logins.",
    },
    "SQL Server firewall does not allow 0.0.0.0/0": {
        "controls": ["SC-07a", "SC-07c", "AC-04"],
        "rationale": (
            "A SQL firewall rule spanning 0.0.0.0–255.255.255.255 allows any internet "
            "source to reach the server. This is a finding."
        ),
        "note": "Remove AllowAllWindowsAzureIps-style 0.0.0.0/0 rules; use private endpoints.",
    },
    "SQL Database point-in-time restore >= 7 days": {
        "controls": ["CP-09", "CP-09(01)", "CP-10"],
        "rationale": (
            "Short-term PITR retention below 7 days cannot recover from delayed discovery "
            "of corruption or ransomware. This is a finding."
        ),
        "note": "Set backup short-term retention to at least 7 days (35 is common for production).",
    },
    "Storage account diagnostic logging enabled": {
        "controls": ["AU-02", "AU-03", "AU-09", "AU-12a"],
        "rationale": (
            "Without diagnostic settings on a storage account, blob/queue/table access is "
            "not retained for review. Missing diagnostics are a finding."
        ),
        "note": "Send StorageRead/Write/Delete (or allLogs) to a Log Analytics workspace.",
    },
    "Flexible server public network access disabled": {
        "controls": ["SC-07a", "SC-07c", "AC-04"],
        "rationale": (
            "A PostgreSQL or MySQL Flexible Server with public network access enabled is "
            "reachable from the internet. This is a finding."
        ),
        "note": "Disable public network access and connect through a private endpoint or VNet.",
    },
    "AKS Azure Policy addon enabled": {
        "controls": ["CM-02", "CM-06", "CM-06(01)"],
        "rationale": (
            "Without the Azure Policy addon, cluster configuration is not gated against "
            "the organization's baseline. This is a finding."
        ),
        "note": "Enable the azurepolicy addon so Gatekeeper constraints apply to the cluster.",
    },
    "Trusted Launch enabled": {
        "controls": ["SI-07", "SI-07(01)", "SI-07(05)"],
        "rationale": (
            "A VM without Trusted Launch (secure boot + vTPM) cannot attest boot integrity "
            "or detect firmware/kernel tampering. This is a finding."
        ),
        "note": "Set security type to TrustedLaunch and enable secure boot and vTPM.",
    },
    "VM automatic patching enabled": {
        "controls": ["SI-02", "SI-02(02)", "CM-02"],
        "rationale": (
            "A VM whose patch mode is Manual or ImageDefault does not receive automatic "
            "OS security updates. This is a finding."
        ),
        "note": "Set patch mode to AutomaticByPlatform (preferred) or AutomaticByOS.",
    },
    "Log Analytics retention >= 1 year": {
        "controls": ["AU-11", "AU-11(01)"],
        "rationale": (
            "A Log Analytics workspace retaining logs for fewer than 365 days does not "
            "meet the FedRAMP audit-record retention baseline. This is a finding."
        ),
        "note": "Set workspace retention to 365 days or more (0 means unlimited).",
    },
    "Azure Policy assignments configured": {
        "controls": ["CM-02", "CM-06", "CA-02"],
        "rationale": (
            "With no Azure Policy assignments, the subscription has no enforced "
            "configuration baseline. This is a finding."
        ),
        "note": "Assign built-in or custom initiatives (e.g. CIS, NIST) at subscription scope.",
    },
    "Azure Policy resources compliant": {
        "controls": ["CM-06", "CM-06(01)", "CA-07"],
        "rationale": (
            "Non-compliant resources mean the assigned baseline is not met. Each "
            "non-compliant resource is a configuration finding."
        ),
        "note": "Remediate or exempt with documented justification; re-evaluate Policy compliance.",
    },
    "Key Vault diagnostic logging enabled": {
        "controls": ["AU-02", "AU-09", "AU-12a"],
        "rationale": (
            "Without diagnostic logging, Key Vault key/secret use is not audited. Missing "
            "diagnostics are a finding."
        ),
        "note": "Send AuditEvent (or allLogs) to a Log Analytics workspace or storage account.",
    },
    "HSM-backed key protection available": {
        "controls": ["SC-12", "SC-13", "SC-13b"],
        "rationale": (
            "Without a Premium Key Vault or managed HSM, customer-managed keys are not "
            "evidenced as FIPS 140 HSM-protected. This is a finding where SC-13 applies."
        ),
        "note": "Use Key Vault Premium or Azure Dedicated HSM / Managed HSM for FIPS 140-2/3 keys.",
    },
    "Policy assignment change alert": {
        "controls": ["AU-06", "AU-06(01)", "SI-04", "CM-06"],
        "rationale": (
            "Without an activity-log alert on policy assignment writes, baseline changes "
            "are not detected. This is a finding."
        ),
        "note": "Alert on Microsoft.Authorization/policyAssignments/write.",
    },
    "NSG change alert": {
        "controls": ["AU-06", "AU-06(01)", "SI-04", "SC-07"],
        "rationale": (
            "Without an activity-log alert on NSG writes, firewall-rule changes go "
            "unnoticed. This is a finding."
        ),
        "note": "Alert on Microsoft.Network/networkSecurityGroups/write.",
    },
    "Role assignment change alert": {
        "controls": ["AU-06", "AU-06(01)", "SI-04", "AC-02"],
        "rationale": (
            "Without an activity-log alert on role assignment writes, privilege grants "
            "are not detected. This is a finding."
        ),
        "note": "Alert on Microsoft.Authorization/roleAssignments/write.",
    },
    "Defender security contact configured": {
        "controls": ["IR-05", "IR-06", "SI-04(05)"],
        "rationale": (
            "Without a Defender security contact, high-severity alerts may not be "
            "delivered to responders. This is a finding."
        ),
        "note": "Configure at least one email on the subscription security contact.",
    },
    "Container registry admin user disabled": {
        "controls": ["AC-06", "IA-05", "IA-02"],
        "rationale": (
            "ACR admin user enables a shared username/password that bypasses Entra. "
            "Admin user enabled is a finding."
        ),
        "note": "Disable admin user and authenticate with Entra or managed identity.",
    },
    "Container registry public network access disabled": {
        "controls": ["SC-07a", "SC-07c", "AC-04"],
        "rationale": (
            "A container registry with public network access enabled is reachable from "
            "the internet. This is a finding."
        ),
        "note": "Disable public network access and pull through a private endpoint.",
    },
    "Container registry anonymous pull disabled": {
        "controls": ["AC-03", "AC-06"],
        "rationale": (
            "Anonymous pull lets anyone retrieve images without authentication. This is "
            "a finding."
        ),
        "note": "Disable anonymous pull; require Entra or token authentication.",
    },
    "Azure OpenAI diagnostic logging enabled": {
        "controls": ["AU-02", "AU-03", "AU-12a"],
        "rationale": (
            "Without diagnostic logging on an Azure OpenAI account, prompts and "
            "completions are not retained for review. This is a finding."
        ),
        "note": "Send Audit/RequestResponse (or allLogs) to a Log Analytics workspace.",
    },
    "Azure OpenAI content filter configured": {
        "controls": ["SI-10", "SI-10(01)"],
        "rationale": (
            "Without a RAI / content-filter policy, harmful or out-of-policy prompts "
            "and completions are not filtered. This is a finding."
        ),
        "note": "Assign a RAI policy (DefaultV2 or custom) on the OpenAI / AI Services account.",
    },
    "Azure OpenAI encrypted with CMK": {
        "controls": ["SC-12", "SC-28", "SC-28(01)"],
        "rationale": (
            "An Azure OpenAI account using only platform-managed keys does not give the "
            "customer control of the encryption key lifecycle. This is a finding where CMK is required."
        ),
        "note": "Configure customer-managed key encryption with Key Vault.",
    },
    "Azure OpenAI public network access disabled": {
        "controls": ["SC-07a", "SC-07c", "AC-04"],
        "rationale": (
            "Azure OpenAI with public network access enabled is reachable from the "
            "internet. This is a finding."
        ),
        "note": "Disable public network access and use a private endpoint.",
    },
    "Azure OpenAI local keys disabled": {
        "controls": ["IA-05", "IA-02", "AC-06"],
        "rationale": (
            "Local API keys on an Azure OpenAI account are long-lived secrets that "
            "bypass Entra Conditional Access and MFA. Local keys enabled is a finding."
        ),
        "note": "Set disableLocalAuth and authenticate with Entra or managed identity.",
    },
    "Public storage account has a private endpoint": {
        "controls": ["SC-07a", "SC-07c", "AC-04"],
        "rationale": (
            "A storage account whose network default action is Allow, with no private "
            "endpoint, is reachable over the public internet. This is a finding."
        ),
        "note": "Set default action to Deny and attach a private endpoint, or restrict to selected networks.",
    },
    "Public SQL server has a private endpoint": {
        "controls": ["SC-07a", "SC-07c", "AC-04"],
        "rationale": (
            "A SQL server with public network access enabled and no private endpoint is "
            "exposed to the internet. This is a finding."
        ),
        "note": "Disable public network access and connect through a private endpoint.",
    },
    "Open Key Vault has a private endpoint": {
        "controls": ["SC-07a", "SC-07c", "AC-04"],
        "rationale": (
            "A Key Vault whose network ACL default action is Allow, with no private "
            "endpoint, is reachable from any network. This is a finding."
        ),
        "note": "Set network ACL default action to Deny and attach a private endpoint.",
    },
    "VM is a backup protected item": {
        "controls": ["CP-09", "CP-09d", "CP-10"],
        "rationale": (
            "A VM that is not a Recovery Services protected item has no Azure Backup "
            "recovery point. This is a finding."
        ),
        "note": "Enable Azure Backup on the VM and confirm it appears as a protected item.",
    },
}
