import json
import zipfile
from pathlib import Path
from datetime import datetime

from _version import VERSION


class EvidencePackager:
    def __init__(self, base_dir: Path = None):
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        self.output_dir = base_dir or Path(f"./cloudgrc_evidence_{timestamp}")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.manifest = {
            "tool": "CloudGRC",
            "version": VERSION,
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "files": [],
            "summary": {},
        }

    def add_file(self, filepath: Path, cloud: str, category: str):
        self.manifest["files"].append({
            "file": filepath.name,
            "cloud": cloud,
            "category": category,
            "path": str(filepath.relative_to(self.output_dir)),
        })

    def write_manifest(self):
        manifest_path = self.output_dir / "MANIFEST.json"
        with open(manifest_path, "w") as f:
            json.dump(self.manifest, f, indent=2, default=str)
        return manifest_path

    def zip_package(self) -> Path:
        zip_path = self.output_dir.parent / f"{self.output_dir.name}.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for file in self.output_dir.rglob("*"):
                zf.write(file, file.relative_to(self.output_dir.parent))
        return zip_path
