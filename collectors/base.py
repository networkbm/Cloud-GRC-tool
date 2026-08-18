from abc import ABC, abstractmethod
from pathlib import Path
from datetime import datetime
import json

from _version import VERSION


FEDRAMP_CONTROL_MAP = {
    "iam":         ["AC-2", "AC-3", "AC-6", "IA-2", "IA-2(1)", "IA-5"],
    "network":     ["SC-7", "SC-7(3)", "AC-4", "CM-7", "AU-12"],
    "storage":     ["SC-28", "SC-28(1)", "AC-3", "AU-9"],
    "compute":     ["CM-2", "CM-6", "SI-2", "SI-7", "SC-28"],
    "logging":     ["AU-2", "AU-3", "AU-9", "AU-11", "AU-12", "SI-4"],
    "encryption":  ["SC-12", "SC-13", "SC-28", "SC-28(1)"],
    "monitoring":  ["SI-4", "SI-4(2)", "AU-6", "IR-5"],
    "vulnerability": ["SI-2", "SI-2(2)", "RA-5", "RA-5(2)"],
    "backup":      ["CP-9", "CP-9(1)", "CP-10"],
    "host":        ["AC-3", "AC-5", "AC-6", "AC-10", "AC-12", "CM-7", "CM-8", "CM-14",
                    "SC-8", "SC-10", "SC-13", "SC-21", "SC-45", "SI-3", "SI-4", "SI-6", "SI-16"],
    "ai":          ["AU-2", "AU-3", "AU-12", "SI-4", "SI-10", "SC-12", "SC-28"],
}


class BaseCollector(ABC):
    def __init__(self):
        self.results = {}
        self.errors = []
        self.category = ""
        self.region = None

    @abstractmethod
    def collect(self) -> dict:
        pass

    def get_fedramp_controls(self) -> list:
        return FEDRAMP_CONTROL_MAP.get(self.category, [])

    def export(self, output_dir: Path) -> Path:
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        region_tag = f"_{self.region}" if self.region else ""
        filename = f"{self.category}{region_tag}_{timestamp}.json"
        filepath = output_dir / filename

        package = {
            "metadata": {
                "category": self.category,
                "region": self.region,
                "fedramp_controls": self.get_fedramp_controls(),
                "collected_at": datetime.utcnow().isoformat() + "Z",
                "tool": "CloudGRC",
                "version": VERSION,
            },
            "data": self.results,
            "errors": self.errors,
        }

        with open(filepath, "w") as f:
            json.dump(package, f, indent=2, default=str)

        return filepath
