import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSLoggingCollector(BaseCollector):
    def __init__(self, session: boto3.Session, collect_global: bool = True):
        super().__init__()
        self.session = session
        self.category = "logging"
        self.collect_global = collect_global

    def collect(self) -> dict:
        cloudtrail = self.session.client("cloudtrail")
        logs = self.session.client("logs")
        config = self.session.client("config")

        try:
            trail_details = []
            trails = ({"trailList": []} if not self.collect_global
                      else cloudtrail.describe_trails(includeShadowTrails=True))
            for trail in trails["trailList"]:
                detail = dict(trail)
                try:
                    status = cloudtrail.get_trail_status(Name=trail["TrailARN"])
                    detail["status"] = {
                        "IsLogging": status.get("IsLogging"),
                        "LatestDeliveryTime": status.get("LatestDeliveryTime"),
                        "LatestDeliveryError": status.get("LatestDeliveryError"),
                    }
                except ClientError:
                    detail["status"] = None

                try:
                    selectors = cloudtrail.get_event_selectors(TrailName=trail["TrailARN"])
                    detail["event_selectors"] = selectors.get("EventSelectors", [])
                except ClientError:
                    detail["event_selectors"] = None

                trail_details.append(detail)
            self.results["cloudtrail_trails"] = trail_details
        except ClientError as e:
            self.errors.append({"action": "describe_trails", "error": str(e)})

        try:
            log_groups = []
            paginator = logs.get_paginator("describe_log_groups")
            for page in paginator.paginate():
                log_groups.extend(page["logGroups"])
            self.results["cloudwatch_log_groups"] = log_groups
        except ClientError as e:
            self.errors.append({"action": "describe_log_groups", "error": str(e)})

        try:
            recorders = config.describe_configuration_recorders()
            self.results["config_recorders"] = recorders["ConfigurationRecorders"]
        except ClientError as e:
            self.errors.append({"action": "describe_configuration_recorders", "error": str(e)})

        try:
            status = config.describe_configuration_recorder_status()
            self.results["config_recorder_status"] = status["ConfigurationRecordersStatus"]
        except ClientError as e:
            self.errors.append({"action": "config_recorder_status", "error": str(e)})

        try:
            rules = []
            paginator = config.get_paginator("describe_config_rules")
            for page in paginator.paginate():
                rules.extend(page["ConfigRules"])
            self.results["config_rules"] = rules
        except ClientError as e:
            self.errors.append({"action": "describe_config_rules", "error": str(e)})

        try:
            channels = config.describe_delivery_channels()
            self.results["config_delivery_channels"] = channels["DeliveryChannels"]
        except ClientError as e:
            self.errors.append({"action": "describe_delivery_channels", "error": str(e)})

        try:
            self.results["config_aggregators"] = config.describe_configuration_aggregators()["ConfigurationAggregators"]
        except ClientError as e:
            self.errors.append({"action": "describe_configuration_aggregators", "error": str(e)})

        try:
            self.results["cloudtrail_event_data_stores"] = (
                cloudtrail.list_event_data_stores()["EventDataStores"]
                if self.collect_global else [])
        except ClientError as e:
            self.errors.append({"action": "list_event_data_stores", "error": str(e)})

        try:
            filters = []
            paginator = logs.get_paginator("describe_metric_filters")
            for page in paginator.paginate():
                filters.extend(page["metricFilters"])
            self.results["log_metric_filters"] = filters
        except ClientError as e:
            self.errors.append({"action": "describe_metric_filters", "error": str(e)})

        return self.results
