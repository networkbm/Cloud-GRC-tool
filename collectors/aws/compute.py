import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSComputeCollector(BaseCollector):
    def __init__(self, session: boto3.Session):
        super().__init__()
        self.session = session
        self.category = "compute"

    def collect(self) -> dict:
        ec2 = self.session.client("ec2")
        elbv2 = self.session.client("elbv2")
        autoscaling = self.session.client("autoscaling")

        # EC2 instances
        try:
            instances = []
            paginator = ec2.get_paginator("describe_instances")
            for page in paginator.paginate():
                for reservation in page["Reservations"]:
                    instances.extend(reservation["Instances"])
            self.results["ec2_instances"] = instances
        except ClientError as e:
            self.errors.append({"action": "describe_instances", "error": str(e)})

        # AMIs (owned by account)
        try:
            amis = ec2.describe_images(Owners=["self"])
            self.results["amis"] = amis["Images"]
        except ClientError as e:
            self.errors.append({"action": "describe_images", "error": str(e)})

        # Launch templates
        try:
            templates = []
            paginator = ec2.get_paginator("describe_launch_templates")
            for page in paginator.paginate():
                templates.extend(page["LaunchTemplates"])
            self.results["launch_templates"] = templates
        except ClientError as e:
            self.errors.append({"action": "describe_launch_templates", "error": str(e)})

        # Auto scaling groups
        try:
            asgs = []
            paginator = autoscaling.get_paginator("describe_auto_scaling_groups")
            for page in paginator.paginate():
                asgs.extend(page["AutoScalingGroups"])
            self.results["auto_scaling_groups"] = asgs
        except ClientError as e:
            self.errors.append({"action": "describe_auto_scaling_groups", "error": str(e)})

        # Load balancers
        try:
            lbs = []
            paginator = elbv2.get_paginator("describe_load_balancers")
            for page in paginator.paginate():
                lbs.extend(page["LoadBalancers"])
            self.results["load_balancers"] = lbs
        except ClientError as e:
            self.errors.append({"action": "describe_load_balancers", "error": str(e)})

        # Target groups
        try:
            tgs = []
            paginator = elbv2.get_paginator("describe_target_groups")
            for page in paginator.paginate():
                tgs.extend(page["TargetGroups"])
            self.results["target_groups"] = tgs
        except ClientError as e:
            self.errors.append({"action": "describe_target_groups", "error": str(e)})

        return self.results
