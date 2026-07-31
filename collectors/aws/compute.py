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
        elb = self.session.client("elb")
        autoscaling = self.session.client("autoscaling")
        awslambda = self.session.client("lambda")
        ecs = self.session.client("ecs")
        eks = self.session.client("eks")

        try:
            instances = []
            paginator = ec2.get_paginator("describe_instances")
            for page in paginator.paginate():
                for reservation in page["Reservations"]:
                    instances.extend(reservation["Instances"])
            self.results["ec2_instances"] = instances
        except ClientError as e:
            self.errors.append({"action": "describe_instances", "error": str(e)})

        try:
            amis = ec2.describe_images(Owners=["self"])
            self.results["amis"] = amis["Images"]
        except ClientError as e:
            self.errors.append({"action": "describe_images", "error": str(e)})

        try:
            templates = []
            paginator = ec2.get_paginator("describe_launch_templates")
            for page in paginator.paginate():
                templates.extend(page["LaunchTemplates"])
            self.results["launch_templates"] = templates
        except ClientError as e:
            self.errors.append({"action": "describe_launch_templates", "error": str(e)})

        try:
            asgs = []
            paginator = autoscaling.get_paginator("describe_auto_scaling_groups")
            for page in paginator.paginate():
                asgs.extend(page["AutoScalingGroups"])
            self.results["auto_scaling_groups"] = asgs
        except ClientError as e:
            self.errors.append({"action": "describe_auto_scaling_groups", "error": str(e)})

        try:
            lbs = []
            paginator = elbv2.get_paginator("describe_load_balancers")
            for page in paginator.paginate():
                lbs.extend(page["LoadBalancers"])
            for lb in lbs:
                arn = lb.get("LoadBalancerArn")
                if not arn:
                    continue
                try:
                    attrs = elbv2.describe_load_balancer_attributes(
                        LoadBalancerArn=arn)["Attributes"]
                    lb["Attributes"] = {a["Key"]: a["Value"] for a in attrs}
                except ClientError:
                    lb["Attributes"] = {}
                try:
                    lb["Listeners"] = elbv2.describe_listeners(
                        LoadBalancerArn=arn)["Listeners"]
                except ClientError:
                    lb["Listeners"] = []
            self.results["load_balancers"] = lbs
        except ClientError as e:
            self.errors.append({"action": "describe_load_balancers", "error": str(e)})

        try:
            tgs = []
            paginator = elbv2.get_paginator("describe_target_groups")
            for page in paginator.paginate():
                tgs.extend(page["TargetGroups"])
            self.results["target_groups"] = tgs
        except ClientError as e:
            self.errors.append({"action": "describe_target_groups", "error": str(e)})

        try:
            self.results["classic_load_balancers"] = elb.describe_load_balancers()["LoadBalancerDescriptions"]
        except ClientError as e:
            self.errors.append({"action": "describe_classic_load_balancers", "error": str(e)})

        try:
            functions = []
            paginator = awslambda.get_paginator("list_functions")
            for page in paginator.paginate():
                functions.extend(page["Functions"])
            for fn in functions:
                fname = fn["FunctionName"]
                try:
                    fn["policy"] = awslambda.get_policy(FunctionName=fname).get("Policy")
                except ClientError:
                    fn["policy"] = None
                try:
                    url = awslambda.get_function_url_config(FunctionName=fname)
                    fn["url_config"] = {"AuthType": url.get("AuthType"),
                                        "FunctionUrl": url.get("FunctionUrl")}
                except ClientError:
                    fn["url_config"] = None
            self.results["lambda_functions"] = functions
        except ClientError as e:
            self.errors.append({"action": "list_functions", "error": str(e)})

        try:
            cluster_arns = []
            paginator = ecs.get_paginator("list_clusters")
            for page in paginator.paginate():
                cluster_arns.extend(page["clusterArns"])
            self.results["ecs_clusters"] = (
                ecs.describe_clusters(clusters=cluster_arns)["clusters"] if cluster_arns else []
            )
        except ClientError as e:
            self.errors.append({"action": "list_clusters_ecs", "error": str(e)})

        try:
            eks_clusters = []
            for name in eks.list_clusters().get("clusters", []):
                eks_clusters.append(eks.describe_cluster(name=name)["cluster"])
            self.results["eks_clusters"] = eks_clusters
        except ClientError as e:
            self.errors.append({"action": "list_clusters_eks", "error": str(e)})

        try:
            self.results["key_pairs"] = ec2.describe_key_pairs()["KeyPairs"]
        except ClientError as e:
            self.errors.append({"action": "describe_key_pairs", "error": str(e)})

        return self.results
