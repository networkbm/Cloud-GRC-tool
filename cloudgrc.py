#!/usr/bin/env python3
"""
CloudGRC - Multi-Cloud Evidence Collection Platform
"""

import sys

import questionary
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, TextColumn, BarColumn, TaskProgressColumn
from rich.panel import Panel
from rich.markup import escape
from rich import box

from output.packager import EvidencePackager

console = Console()

DEMO_MODE = "--demo" in sys.argv
HOST_ONLY = "--host-only" in sys.argv
HOST_MODE = "--host" in sys.argv or HOST_ONLY
ASSUME_YES = "--yes" in sys.argv or "-y" in sys.argv
EICAR_TEST = "--eicar-test" in sys.argv


def _arg_value(name: str):
    """Return the value for `--name=VALUE` or `--name VALUE`, else None."""
    prefix = f"--{name}="
    for i, arg in enumerate(sys.argv):
        if arg.startswith(prefix):
            return arg[len(prefix):]
        if arg == f"--{name}" and i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return None


def _arg_list(name: str):
    """Return a comma/space-separated flag value as a lowercased list, else None."""
    raw = _arg_value(name)
    if raw is None:
        return None
    return [item.strip().lower() for item in raw.replace(",", " ").split() if item.strip()]


def _tls_target():
    for arg in sys.argv:
        if arg.startswith("--tls-target="):
            value = arg.split("=", 1)[1]
            host, _, port = value.partition(":")
            return host, int(port) if port else 443
    return "", 443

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
    ("ai",            "AI / Bedrock       ",  "Bedrock invocation logging, guardrails, custom-model encryption"),
]

BANNER = """
 ██████╗██╗      ██████╗ ██╗   ██╗██████╗  ██████╗ ██████╗  ██████╗
██╔════╝██║     ██╔═══██╗██║   ██║██╔══██╗██╔════╝ ██╔══██╗██╔════╝
██║     ██║     ██║   ██║██║   ██║██║  ██║██║  ███╗██████╔╝██║
██║     ██║     ██║   ██║██║   ██║██║  ██║██║   ██║██╔══██╗██║
╚██████╗███████╗╚██████╔╝╚██████╔╝██████╔╝╚██████╔╝██║  ██║╚██████╗
 ╚═════╝╚══════╝ ╚═════╝  ╚═════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝
"""


def _cred_error(e) -> str:
    if isinstance(e, ImportError):
        return "SDK not installed — run pip install -r requirements.txt"
    first_sentence = " ".join(str(e).split()).split(". ")[0].rstrip(".")
    return f"Not configured — {first_sentence}"


def detect_credentials():
    if DEMO_MODE:
        return {
            "AWS":   (True,  "Account: 123456789012 [demo]"),
            "Azure": (True,  "Subscriptions: 2 [demo]"),
            "GCP":   (True,  "Project: my-demo-project [demo]"),
        }

    results = {}

    try:
        import boto3
        sts = boto3.Session().client("sts")
        identity = sts.get_caller_identity()
        results["AWS"] = (True, f"Account: {identity.get('Account', 'unknown')}")
    except Exception as e:
        results["AWS"] = (False, _cred_error(e))

    try:
        import os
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
        results["Azure"] = (True, f"{len(subs)} subscription(s)") if subs else (False, "No subscriptions found")
    except Exception as e:
        results["Azure"] = (False, _cred_error(e))

    try:
        import google.auth
        _, project_id = google.auth.default()
        results["GCP"] = (True, f"Project: {project_id or 'unknown'}")
    except Exception as e:
        results["GCP"] = (False, _cred_error(e))

    return results


def build_aws_collectors(session, categories: list, collect_global: bool = True):
    from collectors.aws.iam import AWSIAMCollector
    from collectors.aws.network import AWSNetworkCollector
    from collectors.aws.storage import AWSStorageCollector
    from collectors.aws.compute import AWSComputeCollector
    from collectors.aws.logging_audit import AWSLoggingCollector
    from collectors.aws.encryption import AWSEncryptionCollector
    from collectors.aws.monitoring import AWSMonitoringCollector
    from collectors.aws.vulnerability import AWSVulnerabilityCollector
    from collectors.aws.backup import AWSBackupCollector
    from collectors.aws.ai import AWSAICollector
    all_c = {
        "iam": AWSIAMCollector(session),
        "network": AWSNetworkCollector(session, collect_global=collect_global),
        "storage": AWSStorageCollector(session, collect_global=collect_global),
        "compute": AWSComputeCollector(session),
        "logging": AWSLoggingCollector(session, collect_global=collect_global),
        "encryption": AWSEncryptionCollector(session),
        "monitoring": AWSMonitoringCollector(session),
        "vulnerability": AWSVulnerabilityCollector(session),
        "backup": AWSBackupCollector(session),
        "ai": AWSAICollector(session),
    }
    return {k: v for k, v in all_c.items() if k in categories}


def get_aws_regions():
    import boto3
    requested = _arg_list("regions")
    if requested and "all" in requested:
        try:
            ec2 = boto3.Session().client("ec2")
            return sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])
        except Exception:
            pass
    if requested:
        return requested
    default = boto3.Session().region_name
    return [default] if default else [None]


def build_azure_collectors(credential, subscription_id: str, categories: list, collect_entra: bool = True):
    from collectors.azure.iam import AzureIAMCollector
    from collectors.azure.network import AzureNetworkCollector
    from collectors.azure.storage import AzureStorageCollector
    from collectors.azure.compute import AzureComputeCollector
    from collectors.azure.logging_audit import AzureLoggingCollector
    from collectors.azure.encryption import AzureEncryptionCollector
    from collectors.azure.monitoring import AzureMonitoringCollector
    from collectors.azure.vulnerability import AzureVulnerabilityCollector
    from collectors.azure.backup import AzureBackupCollector
    from collectors.azure.ai import AzureAICollector
    all_c = {
        "iam": AzureIAMCollector(credential, subscription_id, collect_entra=collect_entra),
        "network": AzureNetworkCollector(credential, subscription_id),
        "storage": AzureStorageCollector(credential, subscription_id),
        "compute": AzureComputeCollector(credential, subscription_id),
        "logging": AzureLoggingCollector(credential, subscription_id),
        "encryption": AzureEncryptionCollector(credential, subscription_id),
        "monitoring": AzureMonitoringCollector(credential, subscription_id),
        "vulnerability": AzureVulnerabilityCollector(credential, subscription_id),
        "backup": AzureBackupCollector(credential, subscription_id),
        "ai": AzureAICollector(credential, subscription_id),
    }
    return {k: v for k, v in all_c.items() if k in categories}


def get_azure_subscription_ids(credential):
    import os
    from azure.mgmt.subscription import SubscriptionClient
    listed = []
    for s in SubscriptionClient(credential).subscriptions.list():
        state = str(getattr(s, "state", "") or "").lower()
        if state in ("", "enabled", "warned"):
            listed.append(s.subscription_id)
    requested = _arg_list("subscriptions")
    env_id = os.environ.get("AZURE_SUBSCRIPTION_ID")
    if requested:
        if "all" in requested:
            return listed
        return requested
    if env_id:
        return [env_id]
    return listed


def get_collectors(cloud: str, categories: list):
    if DEMO_MODE:
        from collectors.mock import get_mock_collectors
        return get_mock_collectors(cloud, categories)

    import boto3
    if cloud == "AWS":
        return build_aws_collectors(boto3.Session(), categories)

    elif cloud == "Azure":
        from azure.identity import DefaultAzureCredential
        cred = DefaultAzureCredential()
        sub_ids = get_azure_subscription_ids(cred)
        sub_id = sub_ids[0] if sub_ids else None
        all_c = build_azure_collectors(cred, sub_id, categories)
        return {k: v for k, v in all_c.items() if k in categories}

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


def collect_host(packager: EvidencePackager) -> list:
    if DEMO_MODE:
        from collectors.host.mock import MockHostCollector
        targets = [(f"host_{d}", MockHostCollector(d)) for d in ("rhel", "ubuntu")]
    else:
        import platform
        from collectors.host.linux import LinuxHostCollector
        if platform.system() != "Linux":
            console.print(
                f"  [yellow]Note:[/] host checks target Linux (RHEL/Ubuntu); this machine "
                f"is [bold]{platform.system()}[/] — results will be limited and some checks "
                f"will report N/A.\n")
        if EICAR_TEST:
            console.print("  [yellow]EICAR test enabled[/] — will fetch the EICAR test file to "
                          "verify anti-malware blocking (intrusive).\n")
        tls_host, tls_port = _tls_target()
        targets = [("host_local", LinuxHostCollector(tls_host, tls_port, eicar_test=EICAR_TEST))]

    summary_rows = []
    for label, collector in targets:
        target_dir = packager.output_dir / label
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            data = collector.collect()
            filepath = collector.export(target_dir)
            packager.add_file(filepath, label.upper(), "host")
            records = sum(len(v) if isinstance(v, (list, dict)) else 1
                          for v in data.values() if v)
            errors = len(collector.errors)
            summary_rows.append({
                "cloud": label.upper(), "category": "host",
                "status": "OK" if errors == 0 else "WARN",
                "records": records, "errors": errors,
                "fedramp_controls": ", ".join(collector.get_fedramp_controls()),
                "file": filepath.name,
            })
        except Exception:
            summary_rows.append({
                "cloud": label.upper(), "category": "host", "status": "FAILED",
                "records": 0, "errors": 1, "fedramp_controls": "", "file": ""})
    return summary_rows


def collect_aws(categories: list, packager: EvidencePackager) -> list:
    import boto3
    regions = get_aws_regions()
    cloud_dir = packager.output_dir / "aws"
    cloud_dir.mkdir(parents=True, exist_ok=True)
    console.print(f"  [dim]Regions: {', '.join(r or 'default' for r in regions)}[/]")

    global_only = {"iam"}
    agg = {}

    for idx, region in enumerate(regions):
        is_primary = idx == 0
        session = boto3.Session(region_name=region) if region else boto3.Session()
        region_categories = [c for c in categories if is_primary or c not in global_only]
        collectors = build_aws_collectors(session, region_categories, collect_global=is_primary)

        with Progress(
            TextColumn(f"  [bold cyan]AWS {(region or 'default'):<14}[/]"),
            BarColumn(bar_width=34),
            TaskProgressColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task("", total=len(collectors))
            for category, collector in collectors.items():
                progress.update(task)
                collector.region = region
                a = agg.setdefault(category, {"records": 0, "errors": 0,
                                              "regions": set(), "controls": ""})
                try:
                    data = collector.collect()
                    filepath = collector.export(cloud_dir)
                    packager.add_file(filepath, "AWS", category)
                    a["records"] += sum(len(v) if isinstance(v, (list, dict)) else 1
                                        for v in data.values() if v)
                    a["errors"] += len(collector.errors)
                    a["regions"].add(region or "default")
                    a["controls"] = ", ".join(collector.get_fedramp_controls())
                except Exception:
                    a["errors"] += 1
                progress.advance(task)

    return [{
        "cloud": "AWS", "category": category,
        "status": "OK" if a["errors"] == 0 else "WARN",
        "records": a["records"], "errors": a["errors"],
        "fedramp_controls": a["controls"],
        "file": f"{len(a['regions'])} region(s)",
    } for category, a in agg.items()]


def collect_azure(categories: list, packager: EvidencePackager) -> list:
    from azure.identity import DefaultAzureCredential
    cred = DefaultAzureCredential()
    sub_ids = get_azure_subscription_ids(cred)
    if not sub_ids:
        console.print("  [red]No Azure subscriptions found.[/]")
        return []

    cloud_dir = packager.output_dir / "azure"
    cloud_dir.mkdir(parents=True, exist_ok=True)
    console.print(f"  [dim]Subscriptions: {', '.join(sub_ids)}[/]")

    agg = {}
    for idx, sub_id in enumerate(sub_ids):
        is_primary = idx == 0
        collectors = build_azure_collectors(cred, sub_id, categories, collect_entra=is_primary)
        label = (sub_id[:8] + "…") if len(sub_id) > 8 else sub_id

        with Progress(
            TextColumn(f"  [bold cyan]Azure {label:<14}[/]"),
            BarColumn(bar_width=34),
            TaskProgressColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task("", total=len(collectors))
            for category, collector in collectors.items():
                progress.update(task)
                collector.region = sub_id
                a = agg.setdefault(category, {"records": 0, "errors": 0,
                                              "subs": set(), "controls": ""})
                try:
                    data = collector.collect()
                    filepath = collector.export(cloud_dir)
                    packager.add_file(filepath, "Azure", category)
                    a["records"] += sum(len(v) if isinstance(v, (list, dict)) else 1
                                        for v in data.values() if v)
                    a["errors"] += len(collector.errors)
                    a["subs"].add(sub_id)
                    a["controls"] = ", ".join(collector.get_fedramp_controls())
                except Exception:
                    a["errors"] += 1
                progress.advance(task)

    return [{
        "cloud": "Azure", "category": category,
        "status": "OK" if a["errors"] == 0 else "WARN",
        "records": a["records"], "errors": a["errors"],
        "fedramp_controls": a["controls"],
        "file": f"{len(a['subs'])} subscription(s)",
    } for category, a in agg.items()]


def collect_cloud(cloud: str, categories: list, packager: EvidencePackager) -> list:
    if not DEMO_MODE and cloud == "AWS":
        return collect_aws(categories, packager)
    if not DEMO_MODE and cloud == "Azure":
        return collect_azure(categories, packager)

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

                summary_rows.append({
                    "cloud": cloud, "category": category, "status": "OK" if errors == 0 else "WARN",
                    "records": records, "errors": errors,
                    "fedramp_controls": controls, "file": filepath.name,
                })
            except Exception:
                summary_rows.append({
                    "cloud": cloud, "category": category, "status": "FAILED",
                    "records": 0, "errors": 1, "fedramp_controls": "", "file": "",
                })

            progress.advance(task)

    return summary_rows


def _exit_prompt():
    if ASSUME_YES or not sys.stdin.isatty():
        console.print("\n  [dim]Evidence package secured. Stay compliant.[/]\n")
        sys.exit(0)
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


def select_mode():
    labels = {
        "cloud": "Cloud evidence",
        "host": "OS / host evidence",
        "both": "Cloud + OS",
        "demo": "Demo",
        "exit": "Exit",
    }
    choice = questionary.select(
        "What would you like to assess?",
        qmark="",
        instruction="(arrow keys, enter to confirm)",
        choices=[
            questionary.Choice("Cloud evidence      — AWS / Azure / GCP", value="cloud"),
            questionary.Choice("OS / host evidence  — this machine's operating system", value="host"),
            questionary.Choice("Cloud + OS          — collect both together", value="both"),
            questionary.Choice("Demo                — sample data, no credentials needed", value="demo"),
            questionary.Choice("Exit", value="exit"),
        ],
        style=questionary.Style([
            ("selected", "fg:cyan bold"),
            ("pointer", "fg:cyan bold"),
            ("highlighted", "fg:cyan bold"),
        ])
    ).ask()
    if choice is not None and sys.stdout.isatty():
        sys.stdout.write("\x1b[1A\x1b[2K")
        sys.stdout.flush()
        console.print(f"  What would you like to assess? [cyan]{labels[choice]}[/]")
    return choice


_NAV_STYLE = questionary.Style([
    ("selected", "fg:cyan bold"),
    ("pointer", "fg:cyan bold"),
    ("highlighted", "fg:cyan bold"),
    ("checkbox-selected", "fg:cyan bold"),
])


def _print_credentials():
    with console.status("  [bold]Checking credentials...[/]", spinner="dots"):
        creds = detect_credentials()
    available = []
    for cloud, (ok, info) in creds.items():
        mark = "[green]✓[/]" if ok else "[red]✗[/]"
        console.print(f"  {mark} [bold]{cloud:<8}[/] " + escape(info))
        if ok:
            available.append(cloud)
    console.print()
    return available


def _select_clouds(available):
    picked = questionary.checkbox(
        "Select cloud providers  (space to select · enter with none selected = back):",
        instruction="(space to select, enter to confirm)",
        qmark="",
        choices=[questionary.Choice(cloud, checked=False) for cloud in available],
        style=_NAV_STYLE,
    ).ask()
    return picked or "back"


def _select_categories():
    console.print("  [dim]Available categories:[/]")
    for key, label, desc in CATEGORIES:
        console.print(f"  [dim]  {label.strip():<22}  {desc}[/]")
    console.print()
    picked = questionary.checkbox(
        "Select categories  (space to select · enter with none selected = back):",
        instruction="(space to select, enter to confirm)",
        qmark="",
        choices=[questionary.Choice(title=label.strip(), value=key, checked=False)
                 for key, label, desc in CATEGORIES],
        style=_NAV_STYLE,
    ).ask()
    return picked or "back"


def _confirm_nav(prompt):
    return questionary.select(
        prompt,
        qmark="",
        instruction="(arrow keys, enter to confirm)",
        choices=[
            questionary.Choice("Start collection", value="start"),
            questionary.Choice("← Back to menu", value="back"),
            questionary.Choice("Exit", value="exit"),
        ],
        style=_NAV_STYLE,
    ).ask() or "exit"


def interactive_flow():
    global DEMO_MODE, HOST_MODE, HOST_ONLY

    while True:
        DEMO_MODE = "--demo" in sys.argv
        HOST_ONLY = "--host-only" in sys.argv
        HOST_MODE = "--host" in sys.argv or HOST_ONLY

        mode = select_mode()
        if mode in (None, "exit"):
            return None
        if mode == "demo":
            DEMO_MODE = True
        elif mode == "host":
            HOST_ONLY = HOST_MODE = True
        elif mode == "both":
            HOST_MODE = True
        console.print()

        if DEMO_MODE:
            console.print("  [yellow]DEMO MODE[/] — No cloud credentials required.\n")
            available = _print_credentials()
            return list(available), [key for key, _, _ in CATEGORIES]

        if HOST_ONLY:
            nav = _confirm_nav("Collect OS evidence from this machine?")
            if nav == "back":
                continue
            if nav == "exit":
                return None
            return [], []

        available = _print_credentials()
        if not available:
            console.print("  [red]No cloud credentials detected.[/] "
                          "[dim]Configure AWS/Azure/GCP, or choose OS / Demo from the menu.[/]\n")
            continue

        step = 0
        selected_clouds = selected_categories = None
        while step >= 0:
            if step == 0:
                selected_clouds = _select_clouds(available)
                if selected_clouds == "back":
                    step = -1
                else:
                    step = 1
            elif step == 1:
                console.print()
                selected_categories = _select_categories()
                if selected_categories == "back":
                    step = 0
                else:
                    step = 2
            else:
                console.print()
                total_ops = len(selected_clouds) * len(selected_categories)
                console.print(f"  [bold]Collecting[/] {len(selected_categories)} categories from "
                              f"{len(selected_clouds)} cloud(s) — [cyan]{total_ops}[/] total operations.\n")
                nav = _confirm_nav("Start collection?")
                if nav == "back":
                    step = 1
                elif nav == "exit":
                    return None
                else:
                    return selected_clouds, selected_categories


def noninteractive_setup():
    if DEMO_MODE:
        console.print("  [yellow]DEMO MODE[/] — No cloud credentials required.\n")

    available_clouds = []
    if not HOST_ONLY:
        available_clouds = _print_credentials()
        if not available_clouds:
            console.print("[red]No cloud credentials detected. Configure AWS/Azure/GCP and try again.[/]")
            console.print("[dim]To assess only this machine's OS configuration, run with --host-only.[/]")
            sys.exit(1)

    clouds_arg = _arg_list("clouds")
    categories_arg = _arg_list("categories")
    valid_categories = [key for key, _, _ in CATEGORIES]

    if HOST_ONLY:
        console.print("  [bold]Host-only mode[/] — collecting OS configuration evidence from this machine.\n")
        return [], []

    if clouds_arg is not None:
        if "all" in clouds_arg:
            selected_clouds = list(available_clouds)
        else:
            by_lower = {c.lower(): c for c in available_clouds}
            unknown = [c for c in clouds_arg if c not in by_lower]
            if unknown:
                console.print(f"[red]Unknown or unavailable cloud(s): {', '.join(unknown)}[/]")
                console.print(f"[dim]Available: {', '.join(available_clouds) or 'none'}[/]")
                sys.exit(1)
            selected_clouds = [by_lower[c] for c in clouds_arg]
    else:
        selected_clouds = _select_clouds(available_clouds)
        if selected_clouds == "back":
            console.print("  [dim]No cloud providers selected.[/]\n")
            _exit_prompt()
            sys.exit(0)

    console.print()

    if categories_arg is not None:
        if "all" in categories_arg:
            selected_categories = list(valid_categories)
        else:
            unknown = [c for c in categories_arg if c not in valid_categories]
            if unknown:
                console.print(f"[red]Unknown categor(y/ies): {', '.join(unknown)}[/]")
                console.print(f"[dim]Valid: {', '.join(valid_categories)}[/]")
                sys.exit(1)
            selected_categories = [c for c in valid_categories if c in categories_arg]
    else:
        selected_categories = _select_categories()
        if selected_categories == "back":
            console.print("  [dim]No categories selected.[/]\n")
            _exit_prompt()
            sys.exit(0)

    console.print()
    total_ops = len(selected_clouds) * len(selected_categories)
    console.print(f"  [bold]Collecting[/] {len(selected_categories)} categories from {len(selected_clouds)} cloud(s) — [cyan]{total_ops}[/] total operations.\n")

    if not (ASSUME_YES or not sys.stdin.isatty()):
        nav = _confirm_nav("Start collection?")
        if nav != "start":
            console.print("Aborted.")
            sys.exit(0)

    return selected_clouds, selected_categories


def main():
    global DEMO_MODE, HOST_MODE, HOST_ONLY
    DEMO_MODE = "--demo" in sys.argv
    HOST_ONLY = "--host-only" in sys.argv
    HOST_MODE = "--host" in sys.argv or HOST_ONLY

    console.print(BANNER, style="bold cyan")
    console.print("  Multi-Cloud Evidence Collection Platform", style="bold white")
    console.print("  [dim]Crafted by[/] [bold cyan]networkbm[/]\n")

    explicit_mode = (DEMO_MODE or HOST_MODE or HOST_ONLY
                     or _arg_value("clouds") is not None
                     or _arg_value("categories") is not None)

    if not explicit_mode and sys.stdin.isatty():
        result = interactive_flow()
        if result is None:
            console.print("\n  [dim]Goodbye.[/]\n")
            return
        selected_clouds, selected_categories = result
    else:
        selected_clouds, selected_categories = noninteractive_setup()

    console.print()

    with console.status("  [bold]Initializing collectors...[/]", spinner="dots"):
        packager = EvidencePackager()
    all_summary = []

    for cloud in selected_clouds:
        console.print(f"  [bold cyan]━━ {cloud} ━━[/]")
        rows = collect_cloud(cloud, selected_categories, packager)
        all_summary.extend(rows)
        console.print()

    if DEMO_MODE or HOST_MODE:
        console.print("  [bold cyan]━━ HOST (OS) ━━[/]")
        all_summary.extend(collect_host(packager))
        console.print()

    from analyzers.checks import analyze, findings_only
    from analyzers import report as report_mod
    with console.status("  [bold]Analyzing evidence...[/]", spinner="dots"):
        results = analyze(packager.output_dir)
    findings = findings_only(results)

    report_mod.annotate_evidence(packager.output_dir, results)
    assessment_json, assessment_csv = report_mod.write_assessment(packager.output_dir, results)
    packager.add_file(assessment_json, "-", "assessment")
    packager.add_file(assessment_csv, "-", "assessment")
    for path in report_mod.write_control_families(packager.output_dir, results):
        packager.add_file(path, "-", "controls")
    packager.manifest["summary"] = report_mod.summarize(results)
    packager.write_manifest()
    zip_path = packager.zip_package()

    overall = report_mod.summarize(results)

    cat_stats = {}
    for r in results:
        key = (r["cloud"].upper(), r["category"])
        d = cat_stats.setdefault(key, {"PASS": 0, "FAIL": 0, "NA": 0,
                                       "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0})
        if r["status"] == "PASS":
            d["PASS"] += 1
        elif r["status"] == "FAIL":
            d["FAIL"] += 1
            d[r["severity"]] = d.get(r["severity"], 0) + 1
        else:
            d["NA"] += 1

    console.print()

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
    table.add_column("Assessment (✓ pass / ✗ fail)", width=26)
    table.add_column("NIST 800-53 Controls", width=32)

    for row in all_summary:
        status = row["status"]
        status_display = (
            "[green]✓ OK[/]"    if status == "OK"   else
            "[yellow]⚠ WARN[/]" if status == "WARN" else
            "[red]✗ FAIL[/]"
        )

        d = cat_stats.get((row["cloud"].upper(), row["category"]), {})
        passed = d.get("PASS", 0)
        failed = d.get("FAIL", 0)
        evaluated = passed + failed
        high = d.get("HIGH", 0) + d.get("CRITICAL", 0)

        if evaluated == 0:
            assessment_display = "[dim]— no checks[/]"
        else:
            rate = round(100 * passed / evaluated)
            rate_color = "green" if failed == 0 else ("red" if high else "yellow")
            fail_part = f"[red]{failed}✗[/]" if failed else "[dim]0✗[/]"
            assessment_display = f"[green]{passed}✓[/] {fail_part}  [{rate_color}]{rate}%[/]"

        table.add_row(
            row["cloud"],
            row["category"],
            status_display,
            str(row["records"]),
            assessment_display,
            f"[dim]{row['fedramp_controls']}[/]",
        )

    console.print(table)
    console.print()

    family_roll = report_mod.by_family(results)
    if family_roll:
        famtable = Table(
            title="NIST 800-53 Control Family Coverage",
            box=box.ROUNDED,
            header_style="bold cyan",
            show_lines=False,
        )
        famtable.add_column("Family", style="bold white", width=6)
        famtable.add_column("Name", width=40)
        famtable.add_column("Controls", justify="right", width=9)
        famtable.add_column("Pass", justify="right", width=6)
        famtable.add_column("Fail", justify="right", width=6)
        famtable.add_column("Compliance", width=22)

        for fam, d in family_roll.items():
            rate = d["compliance_rate"]
            if rate is None:
                rate_display = "[dim]n/a[/]"
            else:
                pct = round(100 * rate)
                bars = round(pct / 10)
                color = "green" if pct == 100 else ("yellow" if pct >= 80 else "red")
                rate_display = f"[{color}]{'█' * bars}{'░' * (10 - bars)} {pct}%[/]"

            famtable.add_row(
                fam,
                f"[dim]{d['name']}[/]",
                str(len(d["controls"])),
                f"[green]{d['passed']}[/]" if d["passed"] else "[dim]0[/]",
                f"[red]{d['failed']}[/]" if d["failed"] else "[dim]0[/]",
                rate_display,
            )

        console.print(famtable)
        console.print()

    control_roll = report_mod.by_control(results)
    if control_roll:
        ctable = Table(
            title="Control Compliance",
            box=box.ROUNDED,
            header_style="bold cyan",
            show_lines=False,
        )
        ctable.add_column("Control", style="bold white", width=12)
        ctable.add_column("Pass",    justify="right", width=6)
        ctable.add_column("Fail",    justify="right", width=6)
        ctable.add_column("N/A",     justify="right", width=6)
        ctable.add_column("Compliance", width=22)

        for control, d in control_roll.items():
            rate = d["compliance_rate"]
            if rate is None:
                rate_display = "[dim]n/a[/]"
            else:
                pct = round(100 * rate)
                bars = round(pct / 10)
                color = "green" if pct == 100 else ("yellow" if pct >= 80 else "red")
                meter = "█" * bars + "░" * (10 - bars)
                rate_display = f"[{color}]{meter} {pct}%[/]"

            ctable.add_row(
                control,
                f"[green]{d['passed']}[/]" if d["passed"] else "[dim]0[/]",
                f"[red]{d['failed']}[/]" if d["failed"] else "[dim]0[/]",
                f"[dim]{d['na']}[/]",
                rate_display,
            )

        console.print(ctable)
        console.print()

    if findings:
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        findings.sort(key=lambda f: sev_order.get(f["severity"], 4))

        grouped = {}
        for f in findings:
            key = (f["severity"], f["cloud"], f["category"], f["detail"], f["control"])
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
        ftable.add_column("Resource", width=26)
        ftable.add_column("Issue / Why it's a finding", width=52)
        ftable.add_column("Controls", width=16)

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

            issue_display = f["detail"]
            if f.get("rationale"):
                issue_display += f"\n[dim italic]{f['rationale']}[/]"
            controls_display = ", ".join(f.get("controls") or [f["control"]])

            ftable.add_row(
                sev_display,
                f["cloud"],
                f["category"],
                resource_display,
                issue_display,
                f"[dim]{controls_display}[/]",
            )

        console.print(ftable)
        console.print()
    console.print()

    rate = overall["compliance_rate"]
    if rate is None:
        compliance_line = "[dim]No resources evaluated[/]"
    else:
        pct = round(100 * rate)
        rc = "green" if pct == 100 else ("yellow" if pct >= 80 else "red")
        compliance_line = (
            f"[{rc}]{pct}% compliant[/] "
            f"([green]{overall['passed']} pass[/] / [red]{overall['failed']} fail[/]"
            f" / [dim]{overall['not_applicable']} n/a[/])"
        )

    console.print(Panel(
        f"[bold green]Evidence package ready[/]\n\n"
        f"  [white]Compliance:[/] {compliance_line}\n"
        f"  [white]Directory: [/] {packager.output_dir}\n"
        f"  [white]Assessment:[/] [cyan]assessment.json[/] · [cyan]assessment.csv[/]\n"
        f"  [white]By control:[/] [cyan]controls/[/]  (AC · AU · CA · CM · CP · IA · IR · RA · SC · SI)\n"
        f"  [white]ZIP file:  [/] [cyan]{zip_path}[/]",
        title="Output",
        border_style="green",
        expand=False,
    ))
    console.print()

    _exit_prompt()


if __name__ == "__main__":
    main()
