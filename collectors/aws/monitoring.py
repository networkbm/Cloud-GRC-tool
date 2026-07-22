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
        macie = self.session.client("macie2")
        sqs = self.session.client("sqs")

        try:
            alarms = []
            paginator = cloudwatch.get_paginator("describe_alarms")
            for page in paginator.paginate():
                alarms.extend(page["MetricAlarms"])
            self.results["cloudwatch_alarms"] = alarms
        except ClientError as e:
            self.errors.append({"action": "describe_alarms", "error": str(e)})

        try:
            topics = []
            paginator = sns.get_paginator("list_topics")
            for page in paginator.paginate():
                topics.extend(page["Topics"])
            for t in topics:
                try:
                    attrs = sns.get_topic_attributes(TopicArn=t["TopicArn"])["Attributes"]
                    t["Policy"] = attrs.get("Policy")
                    t["KmsMasterKeyId"] = attrs.get("KmsMasterKeyId")
                except ClientError:
                    t["Policy"] = None
            self.results["sns_topics"] = topics
        except ClientError as e:
            self.errors.append({"action": "list_topics", "error": str(e)})

        try:
            queues = []
            for url in sqs.list_queues().get("QueueUrls", []):
                q = {"QueueUrl": url}
                try:
                    attrs = sqs.get_queue_attributes(
                        QueueUrl=url,
                        AttributeNames=["Policy", "QueueArn", "KmsMasterKeyId", "SqsManagedSseEnabled"],
                    )["Attributes"]
                    q.update({
                        "Policy": attrs.get("Policy"),
                        "QueueArn": attrs.get("QueueArn"),
                        "KmsMasterKeyId": attrs.get("KmsMasterKeyId"),
                        "SqsManagedSseEnabled": attrs.get("SqsManagedSseEnabled"),
                    })
                except ClientError:
                    pass
                queues.append(q)
            self.results["sqs_queues"] = queues
        except ClientError as e:
            self.errors.append({"action": "list_queues", "error": str(e)})

        try:
            rules = []
            paginator = events.get_paginator("list_rules")
            for page in paginator.paginate():
                rules.extend(page["Rules"])
            self.results["eventbridge_rules"] = rules
        except ClientError as e:
            self.errors.append({"action": "list_rules", "error": str(e)})

        try:
            detectors = guardduty.list_detectors()
            detector_details = []
            for detector_id in detectors.get("DetectorIds", []):
                detail = guardduty.get_detector(DetectorId=detector_id)
                detail["DetectorId"] = detector_id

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

        try:
            self.results["security_hub_standards"] = securityhub.get_enabled_standards()["StandardsSubscriptions"]
        except ClientError as e:
            self.errors.append({"action": "get_enabled_standards", "error": str(e)})

        try:
            self.results["cloudwatch_dashboards"] = cloudwatch.list_dashboards()["DashboardEntries"]
        except ClientError as e:
            self.errors.append({"action": "list_dashboards", "error": str(e)})

        try:
            self.results["macie_session"] = macie.get_macie_session()
        except ClientError as e:
            self.errors.append({"action": "get_macie_session", "error": str(e)})

        return self.results
