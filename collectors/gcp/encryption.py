from collectors.base import BaseCollector

try:
    from google.cloud import kms_v1
except ImportError:
    pass


class GCPEncryptionCollector(BaseCollector):
    def __init__(self, project_id: str, credentials=None):
        super().__init__()
        self.project_id = project_id
        self.credentials = credentials
        self.category = "encryption"

    def collect(self) -> dict:
        try:
            kms_client = kms_v1.KeyManagementServiceClient(credentials=self.credentials)

            # Key rings (across all locations)
            try:
                locations = ["global", "us", "us-east1", "us-east4", "us-central1",
                             "us-west1", "us-west2", "europe-west1", "europe-west2",
                             "asia-east1", "asia-northeast1"]
                all_keyrings = []
                all_keys = []

                for location in locations:
                    parent = f"projects/{self.project_id}/locations/{location}"
                    try:
                        keyrings = list(kms_client.list_key_rings(parent=parent))
                        for kr in keyrings:
                            all_keyrings.append({
                                "name": kr.name,
                                "location": location,
                                "create_time": str(kr.create_time),
                            })

                            # Keys in this keyring
                            try:
                                keys = list(kms_client.list_crypto_keys(parent=kr.name))
                                for key in keys:
                                    all_keys.append({
                                        "name": key.name,
                                        "purpose": kms_v1.CryptoKey.CryptoKeyPurpose(key.purpose).name,
                                        "rotation_period": str(key.rotation_period) if key.rotation_period else None,
                                        "next_rotation_time": str(key.next_rotation_time) if key.next_rotation_time else None,
                                        "primary_state": kms_v1.CryptoKeyVersion.CryptoKeyVersionState(
                                            key.primary.state).name if key.primary else None,
                                    })
                            except Exception:
                                pass
                    except Exception:
                        pass

                self.results["kms_key_rings"] = all_keyrings
                self.results["kms_keys"] = all_keys
            except Exception as e:
                self.errors.append({"action": "kms_keys", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "gcp_encryption_init", "error": str(e)})

        return self.results
