# CloudGRC

Multi-cloud compliance evidence collector for AWS, GCP, and Azure.  
Connect to your cloud environment, select what to collect, and receive a packaged ZIP of evidence mapped to NIST 800-53 controls — ready for audits, assessments, and POA&Ms.

Crafted by networkbm

---

## What it collects

Read-only collection across nine categories and 160+ resource types for AWS, Azure, and GCP:

| Category | Evidence (AWS · Azure · GCP) |
|---|---|
| IAM | Users, roles, groups, MFA, access keys, password policy, root account summary, custom policy documents, SAML/OIDC providers, Access Analyzer · role assignments/definitions · service accounts, custom roles, IAM bindings |
| Network | VPCs, subnets, security groups, NACLs, route tables, flow logs, transit/VPN gateways, WAF, Route53, CloudFront, API Gateway · VNets, NSGs, load balancers, app gateways, private endpoints · VPC networks, firewall rules, routers, forwarding rules, backend services |
| Storage | S3 (policy/ACL/encryption/logging/versioning), EBS volumes + snapshots, RDS instances/clusters/snapshots, DynamoDB, EFS, Redshift, ElastiCache · storage accounts, managed disks, SQL servers/DBs · GCS buckets, Cloud SQL |
| Compute | EC2 (+ metadata options), AMIs, Lambda (policy + URL), **EKS**, ECS, ELBs, ASGs, key pairs · VMs, scale sets, disks, images, **AKS** · GCE (+ shielded/metadata), **GKE**, disks, images, instance templates |
| Logging | CloudTrail (+ KMS/CWL), CloudWatch log groups, AWS Config, metric filters · Azure Monitor diagnostics, log profiles · GCP log sinks, buckets, exclusions, metrics |
| Encryption | KMS keys (+ policy/rotation), ACM certs, Secrets Manager (+ policy), SSM params · Key Vaults, managed HSMs · Cloud KMS keys/rings |
| Monitoring | GuardDuty, Security Hub, CloudWatch alarms, SNS/SQS (+ policies), Macie · Defender plans, metric/activity alerts · SCC findings, alert policies, uptime checks |
| Vulnerability | Inspector2, ECR (+ policy/scan), SSM patch compliance/baselines · Defender assessments, secure score, security alerts · SCC vulnerability/misconfig findings |
| Backup | AWS Backup plans/vaults/jobs, RDS backup config, DLM · Recovery Services vaults, backup policies · disk snapshots, snapshot schedules, Cloud SQL backups |

---

## What it checks

CloudGRC doesn't just collect — it evaluates every resource against a NIST 800-53 control and emits a PASS / FAIL / N-A verdict. **250+ checks** across ten NIST families (AC, AU, CA, CM, CP, IA, IR, RA, SC, SI), including:

- **Encryption at rest** — S3, EBS, EBS/RDS snapshots, RDS/Aurora, DynamoDB, EFS, Redshift, Azure disks, GCS, SQS
- **Public exposure via resource policy** — S3, KMS, IAM, **Lambda**, SNS, SQS, ECR, Secrets Manager, EFS, API Gateway (detects `Principal:"*"` grants)
- **Network exposure** — security groups, NSGs, firewall rules, NACLs on admin ports; RDS/Cloud SQL public access
- **Identity** — MFA, access-key age, password policy, root account, wildcard-admin IAM policies, primitive/over-broad roles
- **Logging & audit** — CloudTrail (logging, validation, multi-region, KMS, CloudWatch integration), flow logs, Config recording, CIS 4.x metric-filter alarms, retention
- **Kubernetes hardening** — EKS/GKE/AKS: private endpoint, audit logging, RBAC, secrets encryption, Workload Identity, network policy
- **Backups & recovery** — retention, backup plans/vaults, PITR, versioning
- **Vulnerability & posture** — Inspector/SCC/Defender findings, patch compliance, ECR scan-on-push, secure score, GuardDuty/Defender enabled
- **Cross-resource** — relationships spanning categories (e.g. internet-facing LB without WAF, public instance behind an SG open to 0.0.0.0/0)

---

## Quickstart

### Prerequisites
- Python 3.9+
- Git

### Install
```bash
git clone https://github.com/networkbm/cloudgrc.git
cd cloudgrc
pip install -r requirements.txt
```

### Run
```bash
python cloudgrc.py
```

> No cloud credentials? Run in demo mode to see the full flow with sample data:
> ```bash
> python cloudgrc.py --demo
> ```

---

## Running in Cloud Shell (Recommended)

The easiest way to use CloudGRC is directly from your cloud provider's shell — credentials are automatically configured, no setup needed.

---

### AWS CloudShell

1. Open the [AWS Console](https://console.aws.amazon.com) and click the **CloudShell** icon in the top navigation bar

2. Clone and install:
```bash
git clone https://github.com/networkbm/cloudgrc.git
cd cloudgrc
pip install -r requirements.txt
```
> `boto3` is pre-installed in AWS CloudShell — `pip install -r requirements.txt` will skip it if already present.

3. Run:
```bash
python cloudgrc.py
```

4. Select **AWS** and choose your evidence categories

5. When collection finishes, download the ZIP:
   - Click **Actions** → **Download file** in the CloudShell toolbar
   - Enter the path shown at the end of the run (e.g. `cloudgrc/cloudgrc_evidence_20260426_143022.zip`)

---

### GCP Cloud Shell

1. Open the [GCP Console](https://console.cloud.google.com) and click the **Activate Cloud Shell** button in the top right

2. Clone and install:
```bash
git clone https://github.com/networkbm/cloudgrc.git
cd cloudgrc
pip install -r requirements.txt
```

3. Run:
```bash
python cloudgrc.py
```

4. Select **GCP** and choose your evidence categories

5. Download the ZIP using the Cloud Shell file browser (**Open Editor** → navigate to the file → right-click → Download)

---

### Azure Cloud Shell

1. Open the [Azure Portal](https://portal.azure.com) and click the **Cloud Shell** icon in the top navigation bar. Select **Bash** when prompted.

2. Clone and install:
```bash
git clone https://github.com/networkbm/cloudgrc.git
cd cloudgrc
pip install --user -r requirements.txt
```

3. Run:
```bash
python cloudgrc.py
```

4. Select **Azure** and choose your evidence categories

5. Download the ZIP using the Cloud Shell toolbar: **Upload/Download files** → **Download** → enter the ZIP path

---

## Output

Every run produces a timestamped directory and ZIP:

```
cloudgrc_evidence_20260426_143022/
├── aws/
│   ├── iam.json
│   ├── storage.json
│   └── ...
├── assessment.json
├── assessment.csv
├── MANIFEST.json
cloudgrc_evidence_20260426_143022.zip
```

Each category JSON file contains:
- `metadata` — category, cloud provider, NIST 800-53 controls, timestamp
- `data` — raw collected evidence
- `errors` — any API permission errors encountered during collection
- `assessment` — the PASS/FAIL/N-A verdict for **every** resource in that file, plus a per-file compliance summary

`assessment.json` / `assessment.csv` are the audit deliverable: every resource's verdict, a per-NIST-control compliance rollup, and an overall compliance rate.

`MANIFEST.json` is an index of every file collected, the cloud it came from, and its category, plus the run-wide assessment summary.

---

## Assessment (PASS / FAIL)

CloudGRC doesn't just flag problems — it evaluates **every** resource against its NIST 800-53 control and records an explicit verdict:

- **PASS** — the resource meets the control (positive evidence for your auditor)
- **FAIL** — a finding, with a severity (this is what needs remediation)
- **N/A** — the control doesn't apply (e.g. rotation on an AWS-managed key)

Because every resource is evaluated, you get a real **coverage denominator** — `IA-2(1): 13/18 PASS (72%)` — and a genuinely "clean" category is distinguishable from one where nothing was collected.

Example findings (the FAIL subset):

| Severity | Finding | Control |
|---|---|---|
| HIGH | MFA not enabled on IAM user | IA-2(1) |
| HIGH | EBS volume not encrypted | SC-28 |
| HIGH | GuardDuty not enabled | SI-4 |
| MEDIUM | Access key older than 90 days | IA-5 |
| MEDIUM | CloudTrail log retention under 1 year | AU-11 |
| LOW | S3 bucket versioning suspended | CP-9 |

At the end of every run CloudGRC prints four tables — collection results (with per-category pass/fail), a **NIST 800-53 Control Family Coverage** rollup (AC, AU, IA, SC …), a per-**Control Compliance** rollup, and the findings list — and each finding is referenced by resource name and control for easy evidence lookup. The same rollups (`by_family`, `by_control`) are written into `assessment.json`.

---

## Credentials Setup

If you are **not** running inside a cloud shell, configure credentials before running CloudGRC.

### AWS

```bash
aws configure
# Enter: AWS Access Key ID, Secret Access Key, default region (e.g. us-east-1), output format (json)
```

Or set environment variables directly:

```bash
export AWS_ACCESS_KEY_ID=your_key
export AWS_SECRET_ACCESS_KEY=your_secret
export AWS_DEFAULT_REGION=us-east-1
```

### GCP

```bash
gcloud auth application-default login
# Opens a browser — sign in with the account that has Viewer access to your project
```

Then set your project:

```bash
gcloud config set project YOUR_PROJECT_ID
```

### Azure

```bash
az login
# Opens a browser — sign in with the account that has Reader access to the subscription
```

---

## Permissions

CloudGRC requires **read-only** access to your cloud environment. No changes are made.

**AWS** — Attach the `ReadOnlyAccess` managed policy to the IAM user or role running the tool.

**GCP** — Assign the `Viewer` role (`roles/viewer`) plus `roles/securitycenter.findingsViewer` on the project.

**Azure** — Assign the `Reader` role on the subscription scope.

---

## Troubleshooting

**`ModuleNotFoundError`** — Run `pip install -r requirements.txt` again or use `pip install --user -r requirements.txt` on Azure Cloud Shell.

**`No cloud credentials detected`** — Make sure you are running inside the correct cloud shell or have credentials configured in your environment:
- AWS: `aws configure` or set `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`
- GCP: `gcloud auth application-default login`
- Azure: `az login`

**Permission errors in output** — The tool logs these under `errors` in each JSON file and continues. Attach the appropriate read-only policy to your account and re-run.
