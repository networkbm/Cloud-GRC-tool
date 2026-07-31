"""
Mock Linux host collector for demo mode — produces representative structured
host evidence so the full pipeline can be exercised without a live Linux host.
"""

from collectors.base import BaseCollector


class MockHostCollector(BaseCollector):
    def __init__(self, distro: str = "rhel"):
        super().__init__()
        self.category = "host"
        self.distro = distro

    def collect(self) -> dict:
        rhel = self.distro in ("rhel", "centos", "amazon", "almalinux", "rocky")
        self.results = {
            "os": {
                "distro": self.distro,
                "pretty_name": "Red Hat Enterprise Linux 9.4" if rhel else "Ubuntu 22.04.4 LTS",
                "hostname": f"{self.distro}-app-01",
            },
            "fips": {
                "fips_enabled": True,
                "fips_mode_setup": True if rhel else None,
                "fips_version": "9.5" if rhel else None,
                "libkcapi_version": "libkcapi-1.4.0-2.el9" if rhel else None,
                "crypto_policy": "FIPS" if rhel else None,
                "encrypt_method": None if rhel else "SHA512",
            },
            "ssh_crypto": {
                "fips_initialized": True,
                "ciphers": ["aes256-gcm@openssh.com", "aes128-gcm@openssh.com"],
                "macs": ["hmac-sha2-512", "hmac-sha2-256"],
                "kex": ["ecdh-sha2-nistp256", "ecdh-sha2-nistp384"],
                "key_sig": ["rsa-sha2-512", "ecdsa-sha2-nistp256"],
                "configured_ciphers": ["aes256-gcm@openssh.com", "aes256-ctr"],
                "configured_macs": ["hmac-sha2-512", "hmac-sha2-256"],
                "configured_kex": ["ecdh-sha2-nistp384", "diffie-hellman-group16-sha512"],
                "configured_key_sig": ["rsa-sha2-512", "ecdsa-sha2-nistp384"],
            },
            "sessions": {
                "maxlogins": 3,
                "client_alive_interval": 600,
                "client_alive_count_max": 1,
            },
            "packages": {
                "gpgcheck": True if rhel else None,
                "allow_unauthenticated": None if rhel else False,
                "orphaned_packages": ["telnet"] if rhel else None,
                "remove_unused_configured": None if rhel else True,
            },
            "nitro": {"ena_module": True, "interface_driver": "ena"},
            "privileged": {
                "sudoers": "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL) ALL",
                "groups": "wheel:x:10:ec2-user\nsudo:x:27:ubuntu",
            },
            "processes": {
                "process_count": 142,
                "running_services": ["sshd.service", "chronyd.service", "ds_agent.service",
                                     "auditd.service", "amazon-ssm-agent.service"],
            },
            "inventory": {
                "installed_packages": ["openssh-server", "audit", "chrony", "curl", "telnet"],
                "count": 5,
            },
            "time_sync": {
                "time_sync_running": True,
                "makestep": "1 -1",
                "sources": "MS Name/IP address  Stratum Poll Reach LastRx Last sample\n"
                           "^* time.aws.com  3  6  377  21  +12us",
                "tracking": "Reference ID    : 0A051B0C (time.aws.com)\nSystem time : 0.000012 seconds",
            },
            "memory_protection": {
                "nx_enabled": True,
                "aslr": None if rhel else 2,
            },
            "antimalware": {"agent_running": False, "agent": None},
            "dnssec": {"servfail_on_bad": True, "noerror_on_good": True},
            "tls": {
                "target": "www.example.com:443",
                "versions": {"tls1": False, "tls1_1": True, "tls1_2": True, "tls1_3": True},
            },
        }
        return self.results
