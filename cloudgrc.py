#!/usr/bin/env python3
"""
CloudGRC - Multi-Cloud Evidence Collection Platform
"""

import sys
import time
from pathlib import Path
from datetime import datetime

import questionary
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel
from rich.text import Text
from rich import box

from output.packager import EvidencePackager

console = Console()

DEMO_MODE = "--demo" in sys.argv

CATEGORIES = [
    ("iam",           "IAM                ",  "Users, roles, policies, MFA, access keys"),
    ("network",       "Network            ",  "VPCs, security groups, firewall rules, flow logs"),
    ("storage",       "Storage            ",  "Buckets, encryption, databases, disks"),
    ("compute",       "Compute            ",  "Instances, containers, load balancers"),
    ("logging",       "Logging & Audit    ",  "CloudTrail, audit logs, log groups, Config"),
    ("encryption",    "Encryption         ",  "KMS keys, key vaults, rotation policies"),
    ("monitoring",    "Monitoring & Alerts",  "Alarms, GuardDuty, Defender, SCC findings"),
    ("vulnerability", "Vulnerability      ",  "Inspector, Defender, SCC vulnerability findings"),
    ("backup",        "Backup             ",  "Backup plans, vaults, snapshots"),
]

BANNER = """
 ██████╗██╗      ██████╗ ██╗   ██╗██████╗  ██████╗ ██████╗  ██████╗
██╔════╝██║     ██╔═══██╗██║   ██║██╔══██╗██╔════╝ ██╔══██╗██╔════╝
██║     ██║     ██║   ██║██║   ██║██║  ██║██║  ███╗██████╔╝██║
██║     ██║     ██║   ██║██║   ██║██║  ██║██║   ██║██╔══██╗██║
╚██████╗███████╗╚██████╔╝╚██████╔╝██████╔╝╚██████╔╝██║  ██║╚██████╗
 ╚═════╝╚══════╝ ╚═════╝  ╚═════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝
"""


# ─── Credential detection ─────────────────────────────────────────────────────

def detect_credentials():
    if DEMO_MODE:
        return {
            "AWS":   (True,  "Account: 123456789012 [demo]"),
            "Azure": (True,  "Subscription: demo-sub-00000001 [demo]"),
            "GCP":   (True,  "Project: my-demo-project [demo]"),
        }

    results = {}

    try:
        import boto3
        sts = boto3.Session().client("sts")
        identity = sts.get_caller_identity()
        results["AWS"] = (True, f"Account: {identity.get('Account', 'unknown')}")
    except Exception as e:
        results["AWS"] = (False, f"Not configured — {str(e)[:60]}")

    try:
        import io, os
        from azure.identity import DefaultAzureCredential
        from azure.mgmt.subscription import SubscriptionClient
        import logging
        logging.getLogger("azure").setLevel(logging.CRITICAL)
        with open(os.devnull, "w") as devnull:
            import sys as _sys
            _stderr, _sys.stderr = _sys.stderr, devnull
            try:
                credential = DefaultAzureCredential()
                subs = list(SubscriptionClient(credential).subscriptions.list())
            finally:
                _sys.stderr = _stderr
        results["Azure"] = (True, f"Subscription: {subs[0].subscription_id}") if subs else (False, "No subscriptions found")
    except Exception as e:
        results["Azure"] = (False, f"Not configured — {str(e)[:60]}")

    try:
        import google.auth
        _, project_id = google.auth.default()
        results["GCP"] = (True, f"Project: {project_id or 'unknown'}")
    except Exception as e:
        results["GCP"] = (False, f"Not configured — {str(e)[:60]}")

    return results


# ─── Collection ────────────────────────────────────────────────────────────────

def get_collectors(cloud: str, categories: list):
    if DEMO_MODE:
        from collectors.mock import get_mock_collectors
        return get_mock_collectors(cloud, categories)

    import boto3
    if cloud == "AWS":
        from collectors.aws.iam import AWSIAMCollector
        from collectors.aws.network import AWSNetworkCollector
        from collectors.aws.storage import AWSStorageCollector
        from collectors.aws.compute import AWSComputeCollector
        from collectors.aws.logging_audit import AWSLoggingCollector
        from collectors.aws.encryption import AWSEncryptionCollector
        from collectors.aws.monitoring import AWSMonitoringCollector
        from collectors.aws.vulnerability import AWSVulnerabilityCollector
        from collectors.aws.backup import AWSBackupCollector
        session = boto3.Session()
        all_c = {
            "iam": AWSIAMCollector(session), "network": AWSNetworkCollector(session),
            "storage": AWSStorageCollector(session), "compute": AWSComputeCollector(session),
            "logging": AWSLoggingCollector(session), "encryption": AWSEncryptionCollector(session),
            "monitoring": AWSMonitoringCollector(session), "vulnerability": AWSVulnerabilityCollector(session),
            "backup": AWSBackupCollector(session),
        }

    elif cloud == "Azure":
        from azure.identity import DefaultAzureCredential
        from azure.mgmt.subscription import SubscriptionClient
        from collectors.azure.iam import AzureIAMCollector
        from collectors.azure.network import AzureNetworkCollector
        from collectors.azure.storage import AzureStorageCollector
        from collectors.azure.compute import AzureComputeCollector
        from collectors.azure.logging_audit import AzureLoggingCollector
        from collectors.azure.encryption import AzureEncryptionCollector
        from collectors.azure.monitoring import AzureMonitoringCollector
        from collectors.azure.vulnerability import AzureVulnerabilityCollector
        from collectors.azure.backup import AzureBackupCollector
        cred = DefaultAzureCredential()
        subs = list(SubscriptionClient(cred).subscriptions.list())
        sub_id = subs[0].subscription_id if subs else None
        all_c = {
            "iam": AzureIAMCollector(cred, sub_id), "network": AzureNetworkCollector(cred, sub_id),
            "storage": AzureStorageCollector(cred, sub_id), "compute": AzureComputeCollector(cred, sub_id),
            "logging": AzureLoggingCollector(cred, sub_id), "encryption": AzureEncryptionCollector(cred, sub_id),
            "monitoring": AzureMonitoringCollector(cred, sub_id), "vulnerability": AzureVulnerabilityCollector(cred, sub_id),
            "backup": AzureBackupCollector(cred, sub_id),
        }

    elif cloud == "GCP":
        import google.auth
        from collectors.gcp.iam import GCPIAMCollector
        from collectors.gcp.network import GCPNetworkCollector
        from collectors.gcp.storage import GCPStorageCollector
        from collectors.gcp.compute import GCPComputeCollector
        from collectors.gcp.logging_audit import GCPLoggingCollector
        from collectors.gcp.encryption import GCPEncryptionCollector
        from collectors.gcp.monitoring import GCPMonitoringCollector
        from collectors.gcp.vulnerability import GCPVulnerabilityCollector
        from collectors.gcp.backup import GCPBackupCollector
        credentials, project_id = google.auth.default()
        all_c = {
            "iam": GCPIAMCollector(project_id, credentials), "network": GCPNetworkCollector(project_id, credentials),
            "storage": GCPStorageCollector(project_id, credentials), "compute": GCPComputeCollector(project_id, credentials),
            "logging": GCPLoggingCollector(project_id, credentials), "encryption": GCPEncryptionCollector(project_id, credentials),
            "monitoring": GCPMonitoringCollector(project_id, credentials), "vulnerability": GCPVulnerabilityCollector(project_id, credentials),
            "backup": GCPBackupCollector(project_id, credentials),
        }
    else:
        return {}

    return {k: v for k, v in all_c.items() if k in categories}


def collect_cloud(cloud: str, categories: list, packager: EvidencePackager) -> list:
    collectors = get_collectors(cloud, categories)
    summary_rows = []
    cloud_dir = packager.output_dir / cloud.lower()
    cloud_dir.mkdir(parents=True, exist_ok=True)

    with Progress(
        TextColumn(f"  [bold cyan]{cloud:<8}[/]"),
        BarColumn(bar_width=40),
        TaskProgressColumn(),
        console=console,
        transient=False,
    ) as progress:
        task = progress.add_task("", total=len(collectors))

        for category, collector in collectors.items():
            progress.update(task)

            try:
                data = collector.collect()
                filepath = collector.export(cloud_dir)
                packager.add_file(filepath, cloud, category)

                records = sum(len(v) if isinstance(v, list) else 1 for v in data.values() if v)
                errors = len(collector.errors)
                controls = ", ".join(collector.get_fedramp_controls())

                status = "✓" if errors == 0 else "⚠"
                summary_rows.append({
                    "cloud": cloud, "category": category, "status": "OK" if errors == 0 else "WARN",
                    "records": records, "errors": errors,
                    "fedramp_controls": controls, "file": filepath.name,
                })
            except Exception as e:
                summary_rows.append({
                    "cloud": cloud, "category": category, "status": "FAILED",
                    "records": 0, "errors": 1, "fedramp_controls": "", "file": "",
                })

            progress.advance(task)

    return summary_rows


# ─── Exit prompt ──────────────────────────────────────────────────────────────

def _exit_prompt():
    action = questionary.select(
        "What would you like to do?",
        qmark="",
        instruction="(arrow keys, enter to confirm)",
        choices=[
            questionary.Choice("Run again", value="again"),
            questionary.Choice("Exit CloudGRC", value="exit"),
        ],
        style=questionary.Style([
            ("selected", "fg:cyan bold"),
            ("pointer", "fg:cyan bold"),
        ])
    ).ask()

    if action == "again":
        console.clear()
        main()
    else:
        console.print("\n  [dim]Evidence package secured. Stay compliant.[/]\n")
        sys.exit(0)


# ─── Main flow ─────────────────────────────────────────────────────────────────

def main():
    console.print(BANNER, style="bold cyan")
    console.print("  Multi-Cloud Evidence Collection Platform", style="bold white")
    console.print("  [dim]Crafted by[/] [bold cyan]networkbm[/]\n")

    if DEMO_MODE:
        console.print("  [yellow]DEMO MODE[/] — No cloud credentials required.\n")

    # Step 1: Credential check
    with console.status("  [bold]Checking credentials...[/]", spinner="dots"):
        creds = detect_credentials()
    available_clouds = []

    for cloud, (ok, info) in creds.items():
        if ok:
            console.print(f"  [green]✓[/] [bold]{cloud:<8}[/] {info}")
            available_clouds.append(cloud)
        else:
            console.print(f"  [red]✗[/] [bold]{cloud:<8}[/] {info}")

    console.print()

    if not available_clouds:
        console.print("[red]No cloud credentials detected. Configure AWS/Azure/GCP and try again.[/]")
        sys.exit(1)

    # Step 2: Select clouds
    selected_clouds = questionary.checkbox(
        "Select cloud providers to collect from:",
        instruction="(space to select, enter to confirm)",
        qmark="",
        choices=[
            questionary.Choice(cloud, checked=False)
            for cloud in available_clouds
        ],
        style=questionary.Style([
            ("checkbox-selected", "fg:cyan bold"),
            ("selected", "fg:cyan"),
            ("pointer", "fg:cyan bold"),
        ])
    ).ask()

    if not selected_clouds:
        console.print("  [dim]No cloud providers selected.[/]\n")
        _exit_prompt()
        return

    console.print()

    # Step 3: Select categories
    console.print("  [dim]Available categories:[/]")
    for key, label, desc in CATEGORIES:
        console.print(f"  [dim]  {label.strip():<22}  {desc}[/]")
    console.print()

    selected_categories = questionary.checkbox(
        "Select categories to collect:",
        instruction="(space to select, enter to confirm)",
        qmark="",
        choices=[
            questionary.Choice(
                title=label.strip(),
                value=key,
                checked=False,
            )
            for key, label, desc in CATEGORIES
        ],
        style=questionary.Style([
            ("checkbox-selected", "fg:cyan bold"),
            ("selected", "fg:cyan"),
            ("pointer", "fg:cyan bold"),
        ])
    ).ask()

    if not selected_categories:
        console.print("  [dim]No categories selected.[/]\n")
        _exit_prompt()
        return

    console.print()

    # Step 4: Confirm
    total_ops = len(selected_clouds) * len(selected_categories)
    console.print(f"  [bold]Collecting[/] {len(selected_categories)} categories from {len(selected_clouds)} cloud(s) — [cyan]{total_ops}[/] total operations.\n")

    confirmed = questionary.confirm("Start collection?", default=True, qmark="").ask()
    if not confirmed:
        console.print("Aborted.")
        sys.exit(0)

    console.print()

    # Step 5: Collect
    with console.status("  [bold]Initializing collectors...[/]", spinner="dots"):
        packager = EvidencePackager()
    all_summary = []

    for cloud in selected_clouds:
        console.print(f"  [bold cyan]━━ {cloud} ━━[/]")
        rows = collect_cloud(cloud, selected_categories, packager)
        all_summary.extend(rows)
        console.print()

    # Step 6: Write outputs
    packager.write_manifest()
    zip_path = packager.zip_package()

    # Step 7: Analyze
    from analyzers.checks import analyze
    with console.status("  [bold]Analyzing evidence...[/]", spinner="dots"):
        findings = analyze(packager.output_dir)

    # Group findings by cloud+category for the summary table
    findings_map = {}
    for f in findings:
        key = (f["cloud"], f["category"])
        findings_map.setdefault(key, {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "CRITICAL": 0})
        findings_map[key][f["severity"]] = findings_map[key].get(f["severity"], 0) + 1

    console.print()

    # Step 8: Results table
    table = Table(
        title="Collection Results",
        box=box.ROUNDED,
        header_style="bold cyan",
        show_lines=True,
    )
    table.add_column("Cloud",    style="bold white", width=8)
    table.add_column("Category", width=18)
    table.add_column("Status",   width=8)
    table.add_column("Records",  justify="right", width=9)
    table.add_column("Issues",   width=20)
    table.add_column("NIST 800-53 Controls", width=35)

    for row in all_summary:
        status = row["status"]
        status_display = (
            "[green]✓ OK[/]"    if status == "OK"   else
            "[yellow]⚠ WARN[/]" if status == "WARN" else
            "[red]✗ FAIL[/]"
        )

        key = (row["cloud"], row["category"])
        counts = findings_map.get(key, {})
        high    = counts.get("HIGH", 0) + counts.get("CRITICAL", 0)
        medium  = counts.get("MEDIUM", 0)
        low     = counts.get("LOW", 0)

        if high:
            issues_display = f"[red]✗ {high} HIGH[/]  [yellow]{medium} MED[/]  [dim]{low} LOW[/]"
        elif medium:
            issues_display = f"[green]✓[/]  [yellow]⚠ {medium} MED[/]  [dim]{low} LOW[/]"
        elif low:
            issues_display = f"[green]✓[/]  [dim]{low} LOW[/]"
        else:
            issues_display = "[green]✓ Clean[/]"

        table.add_row(
            row["cloud"],
            row["category"],
            status_display,
            str(row["records"]),
            issues_display,
            f"[dim]{row['fedramp_controls']}[/]",
        )

    console.print(table)
    console.print()

    # Step 9: Findings table — group repeated issue+cloud+category into one row
    if findings:
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda f: sev_order.get(f["severity"], 4))

        # Group by (severity, cloud, category, issue, control)
        grouped = {}
        for f in findings:
            key = (f["severity"], f["cloud"], f["category"], f["issue"], f["control"])
            if key not in grouped:
                grouped[key] = {"resources": [], **f}
            grouped[key]["resources"].append(f["resource"])

        grouped_findings = list(grouped.values())
        total_raw = len(findings)
        total_grouped = len(grouped_findings)
        title = f"Findings  ({total_raw} total" + (f", {total_grouped} unique)" if total_raw != total_grouped else ")")

        ftable = Table(
            title=title,
            box=box.ROUNDED,
            header_style="bold red",
            show_lines=True,
        )
        ftable.add_column("Sev",      width=8)
        ftable.add_column("Cloud",    width=8)
        ftable.add_column("Category", width=14)
        ftable.add_column("Resource", width=30)
        ftable.add_column("Issue",    width=45)
        ftable.add_column("Control",  width=12)

        for f in grouped_findings:
            sev = f["severity"]
            sev_display = (
                "[bold red]CRITICAL[/]" if sev == "CRITICAL" else
                "[red]HIGH[/]"          if sev == "HIGH"     else
                "[yellow]MEDIUM[/]"     if sev == "MEDIUM"   else
                "[dim]LOW[/]"
            )
            resources = f["resources"]
            if len(resources) == 1:
                resource_display = resources[0]
            else:
                resource_display = f"{resources[0].split('(')[0].strip()} ({len(resources)} regions)"

            ftable.add_row(
                sev_display,
                f["cloud"],
                f["category"],
                resource_display,
                f["issue"],
                f"[dim]{f['control']}[/]",
            )

        console.print(ftable)
        console.print()
    console.print()
    console.print(Panel(
        f"[bold green]Evidence package ready[/]\n\n"
        f"  [white]Directory:[/] {packager.output_dir}\n"
        f"  [white]ZIP file: [/] [cyan]{zip_path}[/]",
        title="Output",
        border_style="green",
        expand=False,
    ))
    console.print()

    # Step 8: Post-collection prompt
    _exit_prompt()


if __name__ == "__main__":
    main()
