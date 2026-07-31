"""Linux host evidence collector: runs read-only host commands (FIPS, SSH crypto, packages, etc.) on RHEL/Ubuntu."""

import os
import platform
import re
import shutil
import subprocess

from collectors.base import BaseCollector


class LinuxHostCollector(BaseCollector):
    def __init__(self, tls_target: str = "", tls_port: int = 443, eicar_test: bool = False):
        super().__init__()
        self.category = "host"
        self.tls_target = tls_target
        self.tls_port = tls_port
        self.eicar_test = eicar_test
        self._sudo = ""

    def _resolve_sudo(self) -> str:
        try:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                return ""
        except Exception:
            return ""
        if not shutil.which("sudo"):
            return ""
        try:
            proc = subprocess.run("sudo -n true", shell=True, capture_output=True,
                                  text=True, timeout=10)
            return "sudo " if proc.returncode == 0 else ""
        except Exception:
            return ""

    def _run(self, cmd: str, timeout: int = 30, sudo: bool = False):
        if sudo and self._sudo:
            cmd = self._sudo + cmd
        try:
            proc = subprocess.run(cmd, shell=True, capture_output=True,
                                  text=True, timeout=timeout)
            return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
        except Exception as e:
            self.errors.append({"action": cmd, "error": str(e)})
            return None, ""

    def _os_release(self) -> dict:
        info = {}
        rc, out = self._run("cat /etc/os-release")
        if rc == 0:
            for line in out.splitlines():
                if "=" in line:
                    key, _, val = line.partition("=")
                    info[key.strip()] = val.strip().strip('"')
        return info

    def collect(self) -> dict:
        self._sudo = self._resolve_sudo()
        os_release = self._os_release()
        distro = (os_release.get("ID") or "").lower()
        self.results["os"] = {
            "system": platform.system(),
            "distro": distro,
            "pretty_name": os_release.get("PRETTY_NAME", ""),
            "hostname": self._run("hostname")[1].strip(),
            "collected_with_sudo": bool(self._sudo),
        }

        self.results["fips"] = self._collect_fips()
        self.results["ssh_crypto"] = self._collect_ssh_crypto()
        self.results["sessions"] = self._collect_sessions()
        self.results["packages"] = self._collect_package_integrity(distro)
        self.results["nitro"] = self._collect_nitro()
        self.results["privileged"] = self._collect_privileged()
        self.results["processes"] = self._collect_processes()
        self.results["inventory"] = self._collect_inventory(distro)
        self.results["time_sync"] = self._collect_time_sync()
        self.results["memory_protection"] = self._collect_memory_protection()
        self.results["antimalware"] = self._collect_antimalware()
        self.results["dnssec"] = self._collect_dnssec()
        if self.tls_target:
            self.results["tls"] = self._collect_tls()
        if self.eicar_test:
            self.results["eicar"] = self._collect_eicar()

        return self.results

    def _collect_fips(self) -> dict:
        fips = {"fips_enabled": None, "crypto_policy": None, "encrypt_method": None,
                "fips_mode_setup": None, "fips_version": None, "libkcapi_version": None}

        rc, out = self._run("cat /proc/sys/crypto/fips_enabled")
        if rc == 0:
            fips["fips_enabled"] = out.strip() == "1"

        rc, out = self._run("fips-mode-setup --check", sudo=True)
        if rc is not None and out.strip():
            fips["fips_mode_setup"] = "fips mode is enabled" in out.lower()

        rc, out = self._run("cat /proc/sys/crypto/fips_version")
        if rc == 0 and out.strip():
            fips["fips_version"] = out.strip()

        rc, out = self._run("rpm -q libkcapi")
        if rc == 0 and "libkcapi" in out and "not installed" not in out.lower():
            fips["libkcapi_version"] = out.strip()

        rc, out = self._run("update-crypto-policies --show")
        if rc == 0 and out.strip():
            fips["crypto_policy"] = out.strip()

        rc, out = self._run("grep -i encrypt_method /etc/login.defs", sudo=True)
        if rc == 0:
            m = re.search(r"ENCRYPT_METHOD\s+(\S+)", out, re.IGNORECASE)
            if m:
                fips["encrypt_method"] = m.group(1).upper()

        return fips

    def _collect_ssh_crypto(self) -> dict:
        rc, out = self._run(
            "ssh -vvv -o StrictHostKeyChecking=no -o Batchmode=yes localhost exit 2>&1")
        fips_initialized = None
        if rc is not None:
            fips_initialized = "fips mode initialized" in out.lower()
        effective = self._effective_ssh_algos()
        return {
            "fips_initialized": fips_initialized,
            "ciphers": self._run("ssh -Q ciphers")[1].split(),
            "macs": self._run("ssh -Q macs")[1].split(),
            "kex": self._run("ssh -Q kex")[1].split(),
            "key_sig": self._run("ssh -Q key-sig")[1].split(),
            "configured_ciphers": effective.get("ciphers"),
            "configured_macs": effective.get("macs"),
            "configured_kex": effective.get("kexalgorithms"),
            "configured_key_sig": effective.get("pubkeyacceptedalgorithms"),
        }

    def _effective_ssh_algos(self) -> dict:
        algos = {}
        rc, out = self._run("sshd -T", sudo=True)
        if rc == 0 and out:
            for line in out.splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[0].lower() in (
                        "ciphers", "macs", "kexalgorithms", "pubkeyacceptedalgorithms"):
                    algos[parts[0].lower()] = [a.strip() for a in parts[1].split(",") if a.strip()]
        if not algos:
            rc, out = self._run(
                "grep -ihE '^(Ciphers|MACs|KexAlgorithms|PubkeyAcceptedAlgorithms)' "
                "/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*", sudo=True)
            if rc == 0:
                for line in out.splitlines():
                    parts = line.split(None, 1)
                    if len(parts) == 2 and parts[0].lower() in (
                            "ciphers", "macs", "kexalgorithms", "pubkeyacceptedalgorithms"):
                        algos[parts[0].lower()] = [a.strip() for a in parts[1].split(",") if a.strip()]
        return algos

    def _collect_sessions(self) -> dict:
        sessions = {"maxlogins": None, "client_alive_interval": None,
                    "client_alive_count_max": None}

        rc, out = self._run(
            "grep -r -s -h '^[^#].*maxlogins' /etc/security/limits.conf /etc/security/limits.d/",
            sudo=True)
        if rc == 0:
            values = [int(m) for m in re.findall(r"maxlogins\s+(\d+)", out)]
            if values:
                sessions["maxlogins"] = max(values)

        rc, out = self._run("grep -irh clientalive /etc/ssh/sshd_config /etc/ssh/sshd_config.d/",
                            sudo=True)
        if rc == 0:
            interval = re.search(r"ClientAliveInterval\s+(\d+)", out, re.IGNORECASE)
            countmax = re.search(r"ClientAliveCountMax\s+(\d+)", out, re.IGNORECASE)
            if interval:
                sessions["client_alive_interval"] = int(interval.group(1))
            if countmax:
                sessions["client_alive_count_max"] = int(countmax.group(1))

        return sessions

    def _collect_package_integrity(self, distro: str) -> dict:
        pkgs = {"gpgcheck": None, "allow_unauthenticated": None,
                "orphaned_packages": None, "remove_unused_configured": None}

        if distro in ("ubuntu", "debian"):
            rc, out = self._run("grep -rh AllowUnauthenticated /etc/apt/apt.conf.d/", sudo=True)
            if rc == 0:
                pkgs["allow_unauthenticated"] = "true" in out.lower()
            elif rc is not None:
                pkgs["allow_unauthenticated"] = False

            rc, out = self._run("grep -iRh remove-unused /etc/apt/apt.conf.d/", sudo=True)
            if rc == 0:
                low = out.lower()
                pkgs["remove_unused_configured"] = (
                    "remove-unused-dependencies" in low and "true" in low)
            elif rc is not None:
                pkgs["remove_unused_configured"] = False
        else:
            rc, out = self._run("grep -i gpgcheck /etc/dnf/dnf.conf", sudo=True)
            if rc == 0:
                m = re.search(r"gpgcheck\s*=\s*(\S+)", out, re.IGNORECASE)
                if m:
                    pkgs["gpgcheck"] = m.group(1).strip().lower() in ("1", "true")

            if shutil.which("package-cleanup"):
                rc, out = self._run("package-cleanup --leaves --quiet", sudo=True)
                if rc == 0:
                    pkgs["orphaned_packages"] = [
                        line.strip() for line in out.splitlines()
                        if line.strip() and "/" not in line and " " not in line.strip()]

        return pkgs

    def _collect_nitro(self) -> dict:
        nitro = {"ena_module": None, "interface_driver": None}

        rc, out = self._run("modinfo ena", sudo=True)
        if rc is not None:
            nitro["ena_module"] = rc == 0 and "filename" in out.lower()

        rc, out = self._run("ip -o link show up")
        iface = None
        if rc == 0 and out:
            for line in out.splitlines():
                m = re.search(r"^\d+:\s*(e[nt][^:@\s]+)", line)
                if m:
                    iface = m.group(1)
                    break
        if iface and shutil.which("ethtool"):
            rc, out = self._run(f"ethtool -i {iface}", sudo=True)
            if rc == 0:
                m = re.search(r"driver:\s*(\S+)", out)
                if m:
                    nitro["interface_driver"] = m.group(1)

        return nitro

    def _collect_privileged(self) -> dict:
        sudoers = self._run("cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null", sudo=True)[1].strip()
        groups = self._run("getent group")[1].strip()
        return {"sudoers": sudoers or None, "groups": groups or None}

    def _collect_processes(self) -> dict:
        procs = self._run("ps aux")[1]
        process_count = len([l for l in procs.splitlines() if l.strip()]) - 1 if procs else None
        services = []
        if shutil.which("systemctl"):
            out = self._run("systemctl --type=service --state=running --no-legend --no-pager")[1]
            services = [line.split()[0] for line in out.splitlines() if line.strip()]
        return {"process_count": max(process_count, 0) if process_count is not None else None,
                "running_services": services or None}

    def _collect_inventory(self, distro: str) -> dict:
        if distro in ("ubuntu", "debian"):
            out = self._run("apt list --installed")[1]
            pkgs = sorted(l.split("/")[0] for l in out.splitlines() if "/" in l)
        else:
            out = self._run("rpm -qa")[1]
            pkgs = sorted(l.strip() for l in out.splitlines() if l.strip())
        return {"installed_packages": pkgs or None, "count": len(pkgs) or None}

    def _collect_time_sync(self) -> dict:
        result = {"time_sync_running": None, "makestep": None, "sources": None, "tracking": None}

        if shutil.which("systemctl"):
            running = self._run("systemctl is-active chronyd")[1].strip() == "active"
            if not running:
                running = self._run("systemctl is-active systemd-timesyncd")[1].strip() == "active"
            result["time_sync_running"] = running

        rc, out = self._run(
            "grep -ih makestep /etc/chrony.conf /etc/chrony/chrony.conf", sudo=True)
        if rc == 0:
            m = re.search(r"makestep\s+(.+)", out, re.IGNORECASE)
            if m:
                result["makestep"] = m.group(1).strip()

        if shutil.which("chronyc"):
            out = self._run("chronyc sources", sudo=True)[1].strip()
            result["sources"] = out or None
            out = self._run("chronyc tracking", sudo=True)[1].strip()
            result["tracking"] = out or None

        return result

    def _collect_memory_protection(self) -> dict:
        mem = {"nx_enabled": None, "aslr": None}

        rc, out = self._run("grep -m1 flags /proc/cpuinfo")
        if rc == 0:
            mem["nx_enabled"] = " nx " in f" {out} "

        rc, out = self._run("sysctl -n kernel.randomize_va_space")
        if rc == 0 and out.strip().isdigit():
            mem["aslr"] = int(out.strip())

        return mem

    def _collect_antimalware(self) -> dict:
        if not shutil.which("systemctl"):
            return {"agent_running": None, "agent": None}
        candidates = ["ds_agent", "clamav-daemon", "clamd", "falcon-sensor",
                      "amazon-ssm-agent", "mdatp"]
        for svc in candidates:
            if self._run(f"systemctl is-active {svc}")[1].strip() == "active":
                return {"agent_running": True, "agent": svc}
        return {"agent_running": False, "agent": None}

    def _collect_dnssec(self) -> dict:
        dnssec = {"servfail_on_bad": None, "noerror_on_good": None}
        if not shutil.which("dig"):
            return dnssec

        rc, ns_out = self._run("grep -m1 '^nameserver' /etc/resolv.conf")
        nameserver = ""
        if rc == 0:
            parts = ns_out.split()
            if len(parts) >= 2:
                nameserver = parts[1]
        at = f"@{nameserver}" if nameserver else ""

        rc, out = self._run(f"dig {at} sigfail.verteiltesysteme.net. A +dnssec")
        if rc is not None and "status:" in out:
            dnssec["servfail_on_bad"] = "status: SERVFAIL" in out

        rc, out = self._run(f"dig {at} sigok.verteiltesysteme.net. A +dnssec")
        if rc is not None and "status:" in out:
            dnssec["noerror_on_good"] = "status: NOERROR" in out

        return dnssec

    def _collect_eicar(self) -> dict:
        import tempfile
        result = {"attempted": True, "blocked": None, "detail": ""}
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "eicar.com.txt")
        rc, out = self._run(
            f"curl -fsS https://secure.eicar.org/eicar.com.txt -o {path}", timeout=45)
        if rc != 0:
            result["blocked"] = True
            result["detail"] = "Download blocked or failed — malware protection may have intercepted it"
            return result
        try:
            with open(path) as f:
                content = f.read()
        except Exception:
            result["blocked"] = True
            result["detail"] = "File absent after download — quarantined by anti-malware"
            self._run(f"rm -rf {tmp}")
            return result
        if "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in content:
            result["blocked"] = False
            result["detail"] = "EICAR test file persisted on disk — endpoint anti-malware did not block it"
        else:
            result["blocked"] = True
            result["detail"] = "EICAR test file empty/quarantined — anti-malware acted on it"
        self._run(f"rm -rf {tmp}")
        return result

    def _collect_tls(self) -> dict:
        versions = {}
        flags = {"tls1": "-tls1", "tls1_1": "-tls1_1",
                 "tls1_2": "-tls1_2", "tls1_3": "-tls1_3"}
        for name, flag in flags.items():
            rc, out = self._run(
                f"echo | openssl s_client -connect {self.tls_target}:{self.tls_port} "
                f"{flag} -no_renegotiation 2>&1")
            if rc is None:
                versions[name] = None
            else:
                versions[name] = "SSL-Session" in out and "Cipher is (NONE)" not in out
        return {"target": f"{self.tls_target}:{self.tls_port}", "versions": versions}
