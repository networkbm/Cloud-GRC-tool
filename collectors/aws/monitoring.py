import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSMonitoringCollector(BaseCollector):
    def __init__(self, session: boto3.Session):
        super().__init__()
        self.session = session
        self.category = "monitoring"

    def collect(self) -> dict:
        cloudwatch = self.session.client("cloudwatch")
        sns = self.session.client("sns")
        events = self.session.client("events")
        guardduty = self.session.client("guardduty")
        securityhub = self.session.client("securityhub")

        # CloudWatch alarms
        try:
            alarms = []
            paginator = cloudwatch.get_paginator("describe_alarms")
            for page in paginator.paginate():
                alarms.extend(page["MetricAlarms"])
            self.results["cloudwatch_alarms"] = alarms
        except ClientError as e:
            self.errors.append({"action": "describe_alarms", "error": str(e)})

        # SNS topics
        try:
            topics = []
            paginator = sns.get_paginator("list_topics")
            for page in paginator.paginate():
                topics.extend(page["Topics"])
            self.results["sns_topics"] = topics
        except ClientError as e:
            self.errors.append({"action": "list_topics", "error": str(e)})

        # EventBridge rules
        try:
            rules = []
            paginator = events.get_paginator("list_rules")
            for page in paginator.paginate():
                rules.extend(page["Rules"])
            self.results["eventbridge_rules"] = rules
        except ClientError as e:
            self.errors.append({"action": "list_rules", "error": str(e)})

        # GuardDuty detectors and findings
        try:
            detectors = guardduty.list_detectors()
            detector_details = []
            for detector_id in detectors.get("DetectorIds", []):
                detail = guardduty.get_detector(DetectorId=detector_id)
                detail["DetectorId"] = detector_id

                # Recent findings
                try:
                    finding_ids = guardduty.list_findings(
                        DetectorId=detector_id,
                        FindingCriteria={
                            "Criterion": {
                                "severity": {"Gte": 4}
                            }
                        },
                        MaxResults=50,
                    )
                    if finding_ids.get("FindingIds"):
                        findings = guardduty.get_findings(
                            DetectorId=detector_id,
                            FindingIds=finding_ids["FindingIds"],
                        )
                        detail["findings"] = findings.get("Findings", [])
                    else:
                        detail["findings"] = []
                except ClientError:
                    detail["findings"] = []

                detector_details.append(detail)
            self.results["guardduty"] = detector_details
        except ClientError as e:
            self.errors.append({"action": "guardduty", "error": str(e)})

        # Security Hub findings
        try:
            sh_findings = []
            paginator = securityhub.get_paginator("get_findings")
            for page in paginator.paginate(
                Filters={"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]},
                MaxResults=100,
            ):
                sh_findings.extend(page["Findings"])
                if len(sh_findings) >= 100:
                    break
            self.results["security_hub_findings"] = sh_findings
        except ClientError as e:
            self.errors.append({"action": "security_hub_findings", "error": str(e)})

        return self.results
