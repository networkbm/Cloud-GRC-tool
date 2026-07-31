import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSNetworkCollector(BaseCollector):
    def __init__(self, session: boto3.Session, collect_global: bool = True):
        super().__init__()
        self.session = session
        self.category = "network"
        self.collect_global = collect_global

    def collect(self) -> dict:
        ec2 = self.session.client("ec2")
        wafv2 = self.session.client("wafv2")
        route53 = self.session.client("route53")
        cloudfront = self.session.client("cloudfront")
        apigateway = self.session.client("apigateway")
        apigatewayv2 = self.session.client("apigatewayv2")

        try:
            vpcs = ec2.describe_vpcs()
            self.results["vpcs"] = vpcs["Vpcs"]
        except ClientError as e:
            self.errors.append({"action": "describe_vpcs", "error": str(e)})

        try:
            sgs = []
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                sgs.extend(page["SecurityGroups"])
            self.results["security_groups"] = sgs
        except ClientError as e:
            self.errors.append({"action": "describe_security_groups", "error": str(e)})

        try:
            nacls = ec2.describe_network_acls()
            self.results["network_acls"] = nacls["NetworkAcls"]
        except ClientError as e:
            self.errors.append({"action": "describe_network_acls", "error": str(e)})

        try:
            route_tables = ec2.describe_route_tables()
            self.results["route_tables"] = route_tables["RouteTables"]
        except ClientError as e:
            self.errors.append({"action": "describe_route_tables", "error": str(e)})

        try:
            flow_logs = ec2.describe_flow_logs()
            self.results["flow_logs"] = flow_logs["FlowLogs"]
        except ClientError as e:
            self.errors.append({"action": "describe_flow_logs", "error": str(e)})

        try:
            peering = ec2.describe_vpc_peering_connections()
            self.results["vpc_peering"] = peering["VpcPeeringConnections"]
        except ClientError as e:
            self.errors.append({"action": "describe_vpc_peering", "error": str(e)})

        try:
            nat = ec2.describe_nat_gateways()
            self.results["nat_gateways"] = nat["NatGateways"]
        except ClientError as e:
            self.errors.append({"action": "describe_nat_gateways", "error": str(e)})

        try:
            subnets = ec2.describe_subnets()
            self.results["subnets"] = subnets["Subnets"]
        except ClientError as e:
            self.errors.append({"action": "describe_subnets", "error": str(e)})

        try:
            igws = ec2.describe_internet_gateways()
            self.results["internet_gateways"] = igws["InternetGateways"]
        except ClientError as e:
            self.errors.append({"action": "describe_internet_gateways", "error": str(e)})

        try:
            eips = ec2.describe_addresses()
            self.results["elastic_ips"] = eips["Addresses"]
        except ClientError as e:
            self.errors.append({"action": "describe_addresses", "error": str(e)})

        try:
            endpoints = ec2.describe_vpc_endpoints()
            self.results["vpc_endpoints"] = endpoints["VpcEndpoints"]
        except ClientError as e:
            self.errors.append({"action": "describe_vpc_endpoints", "error": str(e)})

        try:
            ice = ec2.describe_instance_connect_endpoints()
            self.results["instance_connect_endpoints"] = ice["InstanceConnectEndpoints"]
        except ClientError as e:
            self.errors.append({"action": "describe_instance_connect_endpoints", "error": str(e)})

        try:
            self.results["transit_gateways"] = ec2.describe_transit_gateways()["TransitGateways"]
        except ClientError as e:
            self.errors.append({"action": "describe_transit_gateways", "error": str(e)})

        try:
            self.results["vpn_connections"] = ec2.describe_vpn_connections()["VpnConnections"]
        except ClientError as e:
            self.errors.append({"action": "describe_vpn_connections", "error": str(e)})

        try:
            self.results["customer_gateways"] = ec2.describe_customer_gateways()["CustomerGateways"]
        except ClientError as e:
            self.errors.append({"action": "describe_customer_gateways", "error": str(e)})

        try:
            nics = []
            paginator = ec2.get_paginator("describe_network_interfaces")
            for page in paginator.paginate():
                nics.extend(page["NetworkInterfaces"])
            self.results["network_interfaces"] = nics
        except ClientError as e:
            self.errors.append({"action": "describe_network_interfaces", "error": str(e)})

        try:
            self.results["waf_web_acls"] = wafv2.list_web_acls(Scope="REGIONAL")["WebACLs"]
        except ClientError as e:
            self.errors.append({"action": "list_web_acls", "error": str(e)})

        try:
            zones = []
            if self.collect_global:
                paginator = route53.get_paginator("list_hosted_zones")
                for page in paginator.paginate():
                    zones.extend(page["HostedZones"])
            self.results["route53_hosted_zones"] = zones
        except ClientError as e:
            self.errors.append({"action": "list_hosted_zones", "error": str(e)})

        try:
            dist = cloudfront.list_distributions().get("DistributionList", {}) if self.collect_global else {}
            self.results["cloudfront_distributions"] = dist.get("Items", [])
        except ClientError as e:
            self.errors.append({"action": "list_distributions", "error": str(e)})

        try:
            self.results["api_gateways_rest"] = apigateway.get_rest_apis()["items"]
        except ClientError as e:
            self.errors.append({"action": "get_rest_apis", "error": str(e)})

        try:
            self.results["api_gateways_http"] = apigatewayv2.get_apis()["Items"]
        except ClientError as e:
            self.errors.append({"action": "get_apis", "error": str(e)})

        return self.results
