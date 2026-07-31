# CloudGRC

Multi-cloud compliance evidence collector for AWS, Azure, and GCP. Connect to your environment, choose what to collect, and get a packaged ZIP of evidence mapped to NIST 800-53 controls, ready for audits, assessments, and POA&Ms.

Crafted by networkbm

---

## What it collects

Read-only collection across ten cloud categories (plus host/OS evidence) and 180+ resource types for AWS, Azure, and GCP:

| Category | Evidence (AWS · Azure · GCP) |
|---|---|
| IAM | Users, roles, groups, MFA, access keys, password policy, root account, custom policies, SAML/OIDC providers, Access Analyzer · role assignments/definitions, classic admins · service accounts, custom roles, IAM bindings |
| Network | VPCs, subnets, security groups, NACLs, route tables, flow logs, NAT/VPC/instance-connect endpoints, gateways, WAF, Route53, CloudFront, API Gateway · VNets, NSGs, load balancers, app gateways, private endpoints, route tables, DDoS plans · VPC networks, firewall rules, routers, forwarding rules, backend services |
| Storage | S3 (policy/ACL/encryption/logging/versioning), EBS + snapshots, RDS instances/clusters/snapshots, DynamoDB, EFS, FSx, Redshift (+ FIPS SSL), ElastiCache · storage accounts, managed disks, SQL servers/DBs (+ TDE/auditing) · GCS buckets, Cloud SQL |
| Compute | EC2 (+ metadata), AMIs, Lambda, EKS, ECS, ELBs, ASGs, key pairs · VMs, scale sets, disks, images, AKS · GCE (+ shielded/metadata), GKE, disks, images, templates |
| Logging | CloudTrail (+ KMS/CWL), CloudWatch log groups, AWS Config, metric filters · Azure Monitor diagnostics, log profiles · GCP log sinks, buckets, exclusions, metrics |
| Encryption | KMS keys (+ policy/rotation), ACM certs, Secrets Manager, SSM params · Key Vaults (+ RBAC/network ACLs), managed HSMs · Cloud KMS keys/rings |
| Monitoring | GuardDuty, Security Hub, CloudWatch alarms, SNS/SQS, Macie · Defender plans, metric/activity alerts, auto-provisioning · SCC findings, alert policies, notification channels, uptime checks |
| Vulnerability | Inspector2, ECR (+ scan), SSM patch compliance · Defender assessments, secure score, security alerts, sub-assessments · SCC vulnerability/misconfig findings |
| Backup | AWS Backup plans/vaults/jobs, RDS backup, DLM · Recovery Services vaults (+ soft delete), backup policies, protected items · disk snapshots, snapshot schedules, Cloud SQL backups |
| AI / Bedrock | Amazon Bedrock model invocation logging, guardrails, custom models + KMS key |
| Host / OS (Linux) | FIPS mode & crypto policy, SSH cipher/MAC/KEX strength, session limits & timeouts, time sync, signed & unused packages, Nitro/ENA, memory protection (NX/ASLR), anti-malware/FIM, DNSSEC, TLS versions, plus sudoers / running-services / software-inventory evidence |

---

## What it checks

CloudGRC evaluates every resource against a NIST 800-53 control and emits a PASS / FAIL / N-A verdict. **200+ distinct checks** (AWS 84 · Azure 57 · GCP 54 · host/OS 25) across ten NIST families (AC, AU, CA, CM, CP, IA, IR, RA, SC, SI), all runnable with **read-only** access. Highlights:

- **Encryption at rest:** AWS S3/EBS/snapshots/RDS/DynamoDB/EFS/FSx/Redshift; Azure SQL TDE, Storage + Key Vault CMK, infrastructure encryption, managed-disk CMK; GCP GCS/disk CMEK, KMS rotation, GKE secrets encryption
- **Encryption in transit:** S3 TLS policy, ELB FIPS listeners, RDS/Redshift FIPS-SSL; Azure Storage HTTPS-only + min TLS 1.2, SQL min TLS 1.2; GCP Cloud SQL SSL, backend-service TLS; host SSH cipher/MAC/KEX strength + weak-TLS probe
- **Public exposure:** S3, KMS, IAM, Lambda, SNS, SQS, ECR, Secrets Manager, EFS, API Gateway (detects `Principal:"*"` grants)
- **Network exposure:** security groups, NSGs (admin/database ports, allow-any), firewall rules, NACLs; RDS/Cloud SQL public access; Azure App Gateway WAF, DDoS plan, default-route; GCP backend TLS, private Google access
- **Identity:** MFA, access-key age, password policy, root account, wildcard-admin policies, federated SAML/OIDC; Azure classic admins, custom-role wildcards, subscription-owner count, guest privileged access; GCP public IAM members, service-account key age
- **Logging & audit:** CloudTrail (logging, validation, multi-region, KMS, CloudWatch), flow logs, Config, CIS 4.x metric-filter alarms; Azure diagnostic settings, activity-log alerts/retention; GCP audit log sinks, metric filters, retention
- **Kubernetes hardening:** EKS/GKE/AKS private endpoint, audit logging, RBAC, secrets encryption, Workload Identity, network policy
- **Backups & recovery:** retention, backup plans/vaults, PITR, versioning, vault soft delete, protected items
- **Vulnerability & posture:** Inspector/SCC/Defender findings, patch compliance, scan-on-push, secure score
- **AI governance (Bedrock):** invocation logging, guardrails, custom-model CMK encryption
- **Host / OS hardening (Linux):** FIPS, SSH crypto strength, session/timeout limits, time sync, signed & unused packages, Nitro/ENA, NX/ASLR, anti-malware/FIM (opt-in EICAR test), DNSSEC, TLS versions; plus privileged-access, running-services, software-inventory evidence
- **Cross-resource:** relationships spanning categories (internet-facing LB without WAF, public instance behind an open security group)

Every finding carries auditor guidance: the precise NIST control IDs (with enhancements), why it is a finding, and an assessor note. These render under each issue in the terminal and as columns in `assessment.csv`.

---

## Install

```bash
git clone https://github.com/networkbm/cloudgrc.git
cd cloudgrc
pip install -r requirements.txt
```

Requires Python 3.9+.

---

## Commands

Launch it, then pick everything from the dashboard. The two commands you actually need:

```bash
python cloudgrc.py          # launch the interactive dashboard
python cloudgrc.py --demo   # sample data, no credentials required
```

The dashboard lets you choose the mode (Cloud, OS, Cloud + OS, Demo) and then the clouds and categories. Everything below is optional and only for scripting or automation.

| Flag | Does |
|---|---|
| `--demo` | Run on sample data, no credentials |
| `--clouds <list>` | Pick clouds non-interactively: `AWS,Azure,GCP` or `all` |
| `--categories <list>` | Pick categories or `all` |
| `--regions <list>` | AWS only. `us-east-1,us-west-2` or `all`. Default: session region |
| `--host` | Also collect this machine's OS evidence |
| `--host-only` | Collect only this machine's OS, no credentials |
| `--tls-target=<host:port>` | TLS-version probe of an endpoint |
| `--eicar-test` | Opt-in anti-malware functional test (intrusive) |
| `--yes` / `-y` | Skip the confirmation prompt |

Categories: `iam`, `network`, `storage`, `compute`, `logging`, `encryption`, `monitoring`, `vulnerability`, `backup`, `ai`.

Cloud checks call APIs and run from anywhere with credentials. Host checks (`--host`, `--host-only`) run shell commands on the machine itself, so run them on the RHEL/Ubuntu instance you are assessing.

---

## Output

Every run produces a timestamped directory and ZIP:

```
cloudgrc_evidence_20260426_143022/
├── aws/
│   ├── iam.json
│   └── ...
├── assessment.json
├── assessment.csv
├── MANIFEST.json
cloudgrc_evidence_20260426_143022.zip
```

- Each category JSON holds `metadata`, raw `data`, `errors`, and an `assessment` block with per-resource verdicts.
- `assessment.json` / `assessment.csv` are the audit deliverable: every verdict, per-control and per-family rollups, and an overall compliance rate. The CSV includes `controls`, `rationale`, and `assessor_note` columns.
- `MANIFEST.json` indexes every collected file plus the run summary.

At the end of each run CloudGRC prints four tables: collection results, NIST family coverage, per-control compliance, and the findings list.

---

## Credentials

Not needed in Cloud Shell. Otherwise:

```bash
aws configure                              # AWS
gcloud auth application-default login      # GCP
az login                                   # Azure
```

## Permissions

CloudGRC needs read-only access and makes no changes.

- **AWS:** `ReadOnlyAccess` managed policy
- **Azure:** `Reader` role on the subscription
- **GCP:** `Viewer` (`roles/viewer`) plus `roles/securitycenter.findingsViewer`
