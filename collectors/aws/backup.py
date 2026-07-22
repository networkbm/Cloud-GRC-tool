import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSBackupCollector(BaseCollector):
    def __init__(self, session: boto3.Session):
        super().__init__()
        self.session = session
        self.category = "backup"

    def collect(self) -> dict:
        backup = self.session.client("backup")
        rds = self.session.client("rds")
        dlm = self.session.client("dlm")

        try:
            plans = []
            paginator = backup.get_paginator("list_backup_plans")
            for page in paginator.paginate():
                for plan in page["BackupPlansList"]:
                    detail = dict(plan)
                    try:
                        full_plan = backup.get_backup_plan(BackupPlanId=plan["BackupPlanId"])
                        detail["rules"] = full_plan["BackupPlan"].get("Rules", [])
                    except ClientError:
                        pass
                    plans.append(detail)
            self.results["backup_plans"] = plans
        except ClientError as e:
            self.errors.append({"action": "list_backup_plans", "error": str(e)})

        try:
            vaults = []
            paginator = backup.get_paginator("list_backup_vaults")
            for page in paginator.paginate():
                vaults.extend(page["BackupVaultList"])
            self.results["backup_vaults"] = vaults
        except ClientError as e:
            self.errors.append({"action": "list_backup_vaults", "error": str(e)})

        try:
            resources = []
            paginator = backup.get_paginator("list_protected_resources")
            for page in paginator.paginate():
                resources.extend(page["Results"])
            self.results["protected_resources"] = resources
        except ClientError as e:
            self.errors.append({"action": "list_protected_resources", "error": str(e)})

        try:
            rds_backups = []
            paginator = rds.get_paginator("describe_db_instances")
            for page in paginator.paginate():
                for db in page["DBInstances"]:
                    rds_backups.append({
                        "DBInstanceIdentifier": db["DBInstanceIdentifier"],
                        "BackupRetentionPeriod": db.get("BackupRetentionPeriod"),
                        "PreferredBackupWindow": db.get("PreferredBackupWindow"),
                        "DeletionProtection": db.get("DeletionProtection"),
                        "MultiAZ": db.get("MultiAZ"),
                    })
            self.results["rds_backup_config"] = rds_backups
        except ClientError as e:
            self.errors.append({"action": "rds_backup_config", "error": str(e)})

        try:
            self.results["dlm_lifecycle_policies"] = dlm.get_lifecycle_policies()["Policies"]
        except ClientError as e:
            self.errors.append({"action": "get_lifecycle_policies", "error": str(e)})

        try:
            jobs = []
            paginator = backup.get_paginator("list_backup_jobs")
            for page in paginator.paginate():
                jobs.extend(page["BackupJobs"])
            self.results["backup_jobs"] = jobs
        except ClientError as e:
            self.errors.append({"action": "list_backup_jobs", "error": str(e)})

        return self.results
