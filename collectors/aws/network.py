import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSNetworkCollector(BaseCollector):
    def __init__(self, session: boto3.Session):
        super().__init__()
        self.session = session
        self.category = "network"

    def collect(self) -> dict:
        ec2 = self.session.client("ec2")

        # VPCs
        try:
            vpcs = ec2.describe_vpcs()
            self.results["vpcs"] = vpcs["Vpcs"]
        except ClientError as e:
            self.errors.append({"action": "describe_vpcs", "error": str(e)})

        # Security groups
        try:
            sgs = []
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                sgs.extend(page["SecurityGroups"])
            self.results["security_groups"] = sgs
        except ClientError as e:
            self.errors.append({"action": "describe_security_groups", "error": str(e)})

        # Network ACLs
        try:
            nacls = ec2.describe_network_acls()
            self.results["network_acls"] = nacls["NetworkAcls"]
        except ClientError as e:
            self.errors.append({"action": "describe_network_acls", "error": str(e)})

        # Route tables
        try:
            route_tables = ec2.describe_route_tables()
            self.results["route_tables"] = route_tables["RouteTables"]
        except ClientError as e:
            self.errors.append({"action": "describe_route_tables", "error": str(e)})

        # VPC flow logs
        try:
            flow_logs = ec2.describe_flow_logs()
            self.results["flow_logs"] = flow_logs["FlowLogs"]
        except ClientError as e:
            self.errors.append({"action": "describe_flow_logs", "error": str(e)})

        # VPC peering
        try:
            peering = ec2.describe_vpc_peering_connections()
            self.results["vpc_peering"] = peering["VpcPeeringConnections"]
        except ClientError as e:
            self.errors.append({"action": "describe_vpc_peering", "error": str(e)})

        # NAT gateways
        try:
            nat = ec2.describe_nat_gateways()
            self.results["nat_gateways"] = nat["NatGateways"]
        except ClientError as e:
            self.errors.append({"action": "describe_nat_gateways", "error": str(e)})

        # Subnets
        try:
            subnets = ec2.describe_subnets()
            self.results["subnets"] = subnets["Subnets"]
        except ClientError as e:
            self.errors.append({"action": "describe_subnets", "error": str(e)})

        # Internet gateways
        try:
            igws = ec2.describe_internet_gateways()
            self.results["internet_gateways"] = igws["InternetGateways"]
        except ClientError as e:
            self.errors.append({"action": "describe_internet_gateways", "error": str(e)})

        # Elastic IPs
        try:
            eips = ec2.describe_addresses()
            self.results["elastic_ips"] = eips["Addresses"]
        except ClientError as e:
            self.errors.append({"action": "describe_addresses", "error": str(e)})

        # VPC endpoints
        try:
            endpoints = ec2.describe_vpc_endpoints()
            self.results["vpc_endpoints"] = endpoints["VpcEndpoints"]
        except ClientError as e:
            self.errors.append({"action": "describe_vpc_endpoints", "error": str(e)})

        return self.results
