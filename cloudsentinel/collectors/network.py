"""
AWS Network & VPC Resource Collector for CloudSentinel.

Collects and normalizes network infrastructure configurations from AWS EC2 APIs
within a single, explicitly resolved AWS region:
- VPCs (CIDRs, default VPC status, tags)
- Subnets (CIDRs, AZs, map-public-ip, route table and NACL association resolution)
- EC2 Instances (state, instance type, attached ENIs, security groups, IMDSv2 metadata options)
- Network Interfaces / ENIs (primary public IPv4, Elastic IPs, private IPs, IPv6 addresses with global routability filtering)
- Security Groups (inbound and outbound rules with protocol normalization, CIDR vs PrefixList vs Group isolation)
- Route Tables (explicit subnet associations, VPC main route table fallback, route entries with active vs blackhole state)
- Internet Gateways (VPC attachment verification)
- Network ACLs (explicit subnet associations, default NACL fallback, ascending rule sorting, ingress/egress separation)

READ-ONLY GUARANTEE:
    This collector executes only read-only AWS operations:
    - ec2:DescribeVpcs
    - ec2:DescribeSubnets
    - ec2:DescribeInstances
    - ec2:DescribeNetworkInterfaces
    - ec2:DescribeSecurityGroups
    - ec2:DescribeRouteTables
    - ec2:DescribeInternetGateways
    - ec2:DescribeNetworkAcls
    Zero resource creation, modification, association toggle, or deletion calls are performed.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from typing import Any
from botocore.exceptions import ClientError

from cloudsentinel.collectors.base import (
    BaseCollector,
    CollectorError,
    CollectorPermissionError,
)
from cloudsentinel.session import SessionManager

logger = logging.getLogger(__name__)


class MalformedResponseError(CollectorError):
    """Raised when an AWS API response structure is malformed or missing required keys."""
    pass

# Protocol normalization mapping: standardizes names/aliases to canonical IANA integer strings
PROTOCOL_NORMALIZATION_MAP: dict[str, str] = {
    "-1": "-1",
    "all": "-1",
    "any": "-1",
    "tcp": "6",
    "6": "6",
    "udp": "17",
    "17": "17",
    "icmp": "1",
    "1": "1",
    "icmpv6": "58",
    "58": "58",
}

# Non-global IPv4 address ranges to exclude from public internet exposure (RFC 6890)
NON_GLOBAL_IPV4_NETWORKS = [
    ipaddress.IPv4Network("0.0.0.0/8"),          # Current Network (RFC 791)
    ipaddress.IPv4Network("10.0.0.0/8"),         # Private-Use (RFC 1918)
    ipaddress.IPv4Network("100.64.0.0/10"),      # Shared Address Space / CGNAT (RFC 6598)
    ipaddress.IPv4Network("127.0.0.0/8"),        # Loopback (RFC 1122)
    ipaddress.IPv4Network("169.254.0.0/16"),     # Link-Local (RFC 3927)
    ipaddress.IPv4Network("172.16.0.0/12"),      # Private-Use (RFC 1918)
    ipaddress.IPv4Network("192.0.0.0/24"),       # IETF Protocol Assignments (RFC 6890)
    ipaddress.IPv4Network("192.0.2.0/24"),       # Documentation TEST-NET-1 (RFC 5737)
    ipaddress.IPv4Network("192.88.99.0/24"),     # 6to4 Relay Anycast (RFC 7526)
    ipaddress.IPv4Network("192.168.0.0/16"),     # Private-Use (RFC 1918)
    ipaddress.IPv4Network("198.18.0.0/15"),      # Benchmarking (RFC 2544)
    ipaddress.IPv4Network("198.51.100.0/24"),    # Documentation TEST-NET-2 (RFC 5737)
    ipaddress.IPv4Network("203.0.113.0/24"),     # Documentation TEST-NET-3 (RFC 5737)
    ipaddress.IPv4Network("224.0.0.0/4"),        # Multicast (RFC 5771)
    ipaddress.IPv4Network("240.0.0.0/4"),        # Reserved / Former Class E (RFC 1112)
    ipaddress.IPv4Network("255.255.255.255/32"), # Limited Broadcast (RFC 919)
]

# IANA Global Unicast Address space (2000::/3)
IPV6_GLOBAL_UNICAST_SPACE = ipaddress.IPv6Network("2000::/3")

# Special-purpose IPv6 networks residing inside 2000::/3 excluded by CloudSentinel security policy
IPV6_SPECIAL_EXCLUSIONS_INSIDE_2000 = [
    ipaddress.IPv6Network("2001:db8::/32"),  # Documentation (RFC 3849 - IANA Globally Reachable: False)
    ipaddress.IPv6Network("2001:2::/48"),    # Benchmarking (RFC 5180, RFC 7335 - IANA Globally Reachable: False)
    ipaddress.IPv6Network("2001:10::/28"),   # Deprecated ORCHID (RFC 4843, RFC 7343 - IANA Globally Reachable: N/A)
    ipaddress.IPv6Network("2001:20::/28"),   # ORCHIDv2 (RFC 7343 - IANA Globally Reachable: True in overlay, excluded by policy)
    ipaddress.IPv6Network("2001:3::/32"),    # AMT (RFC 7450 - IANA Globally Reachable: True for discovery relays, excluded by policy)
    ipaddress.IPv6Network("2002::/16"),      # 6to4 Anycast (RFC 3056, RFC 7526 - IANA Globally Reachable: N/A / deprecated)
]


def normalize_protocol(proto: Any) -> str:
    """Normalizes protocol representation to canonical IANA integer string."""
    if proto is None or proto == "" or proto == "*":
        return "-1"
    key = str(proto).lower().strip()
    return PROTOCOL_NORMALIZATION_MAP.get(key, key)


def is_publicly_routable_ipv4(addr_str: Any) -> bool:
    """
    Validates whether an IPv4 address string represents a globally routable public unicast address.
    Rejects private (RFC 1918), loopback, link-local, CGNAT (RFC 6598), documentation (RFC 5737),
    benchmarking, multicast, reserved Class E, unspecified, and malformed inputs.
    Explicitly rejects multicast (224.0.0.0/4) because Python's IPv4Address.is_global classifies it as True.
    """
    if not addr_str or not isinstance(addr_str, str):
        return False
    try:
        ip = ipaddress.IPv4Address(addr_str.strip())
        if (
            not ip.is_global
            or ip.is_multicast
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
        for non_global in NON_GLOBAL_IPV4_NETWORKS:
            if ip in non_global:
                return False
        return True
    except ValueError:
        return False


def is_publicly_routable_ipv6(addr_str: Any) -> bool:
    """
    Validates whether an IPv6 address string represents a globally routable public address.
    Strictly enforces membership within the IANA Global Unicast Address space (2000::/3).
    Rejects link-local, loopback, multicast, unspecified, ULA (fc00::/7), translation prefixes
    (64:ff9b::/96, 64:ff9b:1::/48), discard (100::/64), and unallocated spaces (4000::/3 - e000::/3).
    Excludes special-purpose allocations residing inside 2000::/3 according to CloudSentinel security policy.
    """
    if not addr_str or not isinstance(addr_str, str):
        return False
    try:
        ip = ipaddress.IPv6Address(addr_str.strip())
        # 1. Enforce membership within 2000::/3 (eliminates unallocated, translation, ULA, link-local, multicast)
        if ip not in IPV6_GLOBAL_UNICAST_SPACE:
            return False
        # 2. Reject private, loopback, link-local, multicast, unspecified
        if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_private or ip.is_multicast:
            return False
        # 3. Reject special-purpose allocations residing inside 2000::/3 by CloudSentinel policy
        for reserved in IPV6_SPECIAL_EXCLUSIONS_INSIDE_2000:
            if ip in reserved:
                return False
        return bool(ip.is_global)
    except ValueError:
        return False


class NetworkCollector(BaseCollector):
    """
    Regional collector for AWS Network & VPC configurations (single-region execution).
    """

    def __init__(
        self,
        session_manager: SessionManager,
        target_region: str | None = None,
    ) -> None:
        super().__init__(session_manager)
        self.target_region = self._resolve_region(target_region)

    @property
    def service_name(self) -> str:
        return "ec2"

    def _resolve_region(self, explicit_region: str | None = None) -> str:
        """
        Resolve the single target AWS region for this scan.
        Precedence:
        1. Explicit override passed to collector constructor.
        2. SessionManager configured region_name.
        3. Environment variables AWS_DEFAULT_REGION or AWS_REGION.
        Raises CollectorError if no region could be resolved. Never silently defaults.
        """
        if explicit_region and explicit_region.strip():
            return explicit_region.strip()

        if self.session_manager.region_name and self.session_manager.region_name.strip():
            return self.session_manager.region_name.strip()

        env_region = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION")
        if env_region and env_region.strip():
            return env_region.strip()

        raise CollectorError(
            "No target region could be resolved for network collection. "
            "Specify a region explicitly, configure it on SessionManager, "
            "or set AWS_DEFAULT_REGION."
        )

    def _get_regional_ec2_client(self, ec2_client: Any | None = None) -> Any:
        """Obtain a regional EC2 client pinned to target_region."""
        if ec2_client is not None:
            return ec2_client
        return self.session_manager.get_client("ec2", region_name=self.target_region)

    def _fetch_all_pages(
        self,
        client: Any,
        api_method_name: str,
        result_key: str,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """
        Executes a paginated EC2 Describe API call using NextToken loop.
        Accumulates and returns all items under result_key.

        Raises:
            MalformedResponseError: If the API response is not a dict, missing result_key,
                                    or result_key does not contain a list.
        """
        method = getattr(client, api_method_name)
        items: list[dict[str, Any]] = []
        next_token: str | None = None

        while True:
            call_kwargs = dict(kwargs)
            if next_token:
                call_kwargs["NextToken"] = next_token

            response = method(**call_kwargs)

            # Validate response structure
            if not isinstance(response, dict):
                raise MalformedResponseError(
                    f"Malformed API response from {api_method_name}: expected dict, got {type(response).__name__}"
                )
            if result_key not in response:
                raise MalformedResponseError(
                    f"Malformed API response from {api_method_name}: missing required array key '{result_key}'"
                )
            page_items = response[result_key]
            if not isinstance(page_items, list):
                raise MalformedResponseError(
                    f"Malformed API response from {api_method_name}: key '{result_key}' must contain a list, "
                    f"got {type(page_items).__name__}"
                )

            items.extend(page_items)

            next_token = response.get("NextToken")
            if not next_token:
                break

        return items

    def collect(self, ec2_client: Any | None = None) -> dict[str, Any]:
        """
        Collect and normalize network and VPC infrastructure in target_region.

        Returns a dictionary with:
        - is_multi_region_scan: False
        - regional_scope: {"assessed_region": <region>}
        - status: "COMPLETE" | "PARTIAL"
        - category_status: dict mapping each of the 8 APIs to "COMPLETE" | "ACCESS_DENIED" | "ERROR"
        - errors: list of diagnostic error strings
        - vpcs, subnets, instances, network_interfaces, security_groups,
          route_tables, internet_gateways, network_acls (normalized collections)
        """
        client = self._get_regional_ec2_client(ec2_client)
        region = self.target_region

        raw_vpcs: list[dict[str, Any]] = []
        raw_subnets: list[dict[str, Any]] = []
        raw_instances: list[dict[str, Any]] = []
        raw_enis: list[dict[str, Any]] = []
        raw_sgs: list[dict[str, Any]] = []
        raw_route_tables: list[dict[str, Any]] = []
        raw_igws: list[dict[str, Any]] = []
        raw_nacls: list[dict[str, Any]] = []

        category_status: dict[str, str] = {}
        errors: list[str] = []

        # 1. DescribeVpcs
        try:
            raw_vpcs = self._fetch_all_pages(client, "describe_vpcs", "Vpcs")
            category_status["vpcs"] = "COMPLETE"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = f"Failed to describe VPCs in {region} [{code}]: {exc}"
            errors.append(msg)
            category_status["vpcs"] = "ACCESS_DENIED" if code in ("UnauthorizedOperation", "AccessDenied") else "ERROR"
        except MalformedResponseError as exc:
            msg = f"Malformed response for VPCs in {region}: {exc}"
            errors.append(msg)
            category_status["vpcs"] = "ERROR"

        # 2. DescribeSubnets
        try:
            raw_subnets = self._fetch_all_pages(client, "describe_subnets", "Subnets")
            category_status["subnets"] = "COMPLETE"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = f"Failed to describe Subnets in {region} [{code}]: {exc}"
            errors.append(msg)
            category_status["subnets"] = "ACCESS_DENIED" if code in ("UnauthorizedOperation", "AccessDenied") else "ERROR"
        except MalformedResponseError as exc:
            msg = f"Malformed response for Subnets in {region}: {exc}"
            errors.append(msg)
            category_status["subnets"] = "ERROR"

        # 3. DescribeInstances
        try:
            reservations = self._fetch_all_pages(client, "describe_instances", "Reservations")
            for res in reservations:
                if not isinstance(res, dict) or "Instances" not in res or not isinstance(res["Instances"], list):
                    raise MalformedResponseError(
                        f"Malformed response in describe_instances: Reservation missing or invalid 'Instances' list"
                    )
                raw_instances.extend(res["Instances"])
            category_status["instances"] = "COMPLETE"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = f"Failed to describe Instances in {region} [{code}]: {exc}"
            errors.append(msg)
            category_status["instances"] = "ACCESS_DENIED" if code in ("UnauthorizedOperation", "AccessDenied") else "ERROR"
        except MalformedResponseError as exc:
            msg = f"Malformed response for Instances in {region}: {exc}"
            errors.append(msg)
            category_status["instances"] = "ERROR"

        # 4. DescribeNetworkInterfaces
        try:
            raw_enis = self._fetch_all_pages(client, "describe_network_interfaces", "NetworkInterfaces")
            category_status["network_interfaces"] = "COMPLETE"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = f"Failed to describe Network Interfaces in {region} [{code}]: {exc}"
            errors.append(msg)
            category_status["network_interfaces"] = "ACCESS_DENIED" if code in ("UnauthorizedOperation", "AccessDenied") else "ERROR"
        except MalformedResponseError as exc:
            msg = f"Malformed response for Network Interfaces in {region}: {exc}"
            errors.append(msg)
            category_status["network_interfaces"] = "ERROR"

        # 5. DescribeSecurityGroups
        try:
            raw_sgs = self._fetch_all_pages(client, "describe_security_groups", "SecurityGroups")
            category_status["security_groups"] = "COMPLETE"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = f"Failed to describe Security Groups in {region} [{code}]: {exc}"
            errors.append(msg)
            category_status["security_groups"] = "ACCESS_DENIED" if code in ("UnauthorizedOperation", "AccessDenied") else "ERROR"
        except MalformedResponseError as exc:
            msg = f"Malformed response for Security Groups in {region}: {exc}"
            errors.append(msg)
            category_status["security_groups"] = "ERROR"

        # 6. DescribeRouteTables
        try:
            raw_route_tables = self._fetch_all_pages(client, "describe_route_tables", "RouteTables")
            category_status["route_tables"] = "COMPLETE"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = f"Failed to describe Route Tables in {region} [{code}]: {exc}"
            errors.append(msg)
            category_status["route_tables"] = "ACCESS_DENIED" if code in ("UnauthorizedOperation", "AccessDenied") else "ERROR"
        except MalformedResponseError as exc:
            msg = f"Malformed response for Route Tables in {region}: {exc}"
            errors.append(msg)
            category_status["route_tables"] = "ERROR"

        # 7. DescribeInternetGateways
        try:
            raw_igws = self._fetch_all_pages(client, "describe_internet_gateways", "InternetGateways")
            category_status["internet_gateways"] = "COMPLETE"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = f"Failed to describe Internet Gateways in {region} [{code}]: {exc}"
            errors.append(msg)
            category_status["internet_gateways"] = "ACCESS_DENIED" if code in ("UnauthorizedOperation", "AccessDenied") else "ERROR"
        except MalformedResponseError as exc:
            msg = f"Malformed response for Internet Gateways in {region}: {exc}"
            errors.append(msg)
            category_status["internet_gateways"] = "ERROR"

        # 8. DescribeNetworkAcls
        try:
            raw_nacls = self._fetch_all_pages(client, "describe_network_acls", "NetworkAcls")
            category_status["network_acls"] = "COMPLETE"
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = f"Failed to describe Network ACLs in {region} [{code}]: {exc}"
            errors.append(msg)
            category_status["network_acls"] = "ACCESS_DENIED" if code in ("UnauthorizedOperation", "AccessDenied") else "ERROR"
        except MalformedResponseError as exc:
            msg = f"Malformed response for Network ACLs in {region}: {exc}"
            errors.append(msg)
            category_status["network_acls"] = "ERROR"

        # Global failure checks: if ALL 8 categories failed
        if len(category_status) == 8 and all(s in ("ACCESS_DENIED", "ERROR") for s in category_status.values()):
            if any(s == "ACCESS_DENIED" for s in category_status.values()):
                raise CollectorPermissionError(
                    f"All network collection API calls in region '{region}' failed due to permissions: {'; '.join(errors)}"
                )
            raise CollectorError(
                f"All network collection API calls in region '{region}' failed: {'; '.join(errors)}"
            )

        # Overall collection status
        overall_status = "COMPLETE" if all(s == "COMPLETE" for s in category_status.values()) else "PARTIAL"

        # Normalization
        vpcs = self._normalize_vpcs(raw_vpcs)
        route_tables = self._normalize_route_tables(raw_route_tables)
        internet_gateways = self._normalize_internet_gateways(raw_igws)
        network_acls = self._normalize_network_acls(raw_nacls)
        security_groups = self._normalize_security_groups(raw_sgs)
        network_interfaces = self._normalize_enis(raw_enis)
        subnets = self._normalize_subnets(raw_subnets, route_tables, network_acls)
        instances = self._normalize_instances(raw_instances)

        return {
            "is_multi_region_scan": False,
            "regional_scope": {
                "assessed_region": region,
            },
            "status": overall_status,
            "category_status": category_status,
            "errors": errors,
            "vpcs": vpcs,
            "subnets": subnets,
            "instances": instances,
            "network_interfaces": network_interfaces,
            "security_groups": security_groups,
            "route_tables": route_tables,
            "internet_gateways": internet_gateways,
            "network_acls": network_acls,
        }

    # -------------------------------------------------------------------------
    # Normalization Helpers
    # -------------------------------------------------------------------------

    def _normalize_vpcs(self, raw_vpcs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized = []
        for v in raw_vpcs:
            vpc_id = v.get("VpcId", "")
            cidr_block = v.get("CidrBlock", "")
            ipv6_sets = v.get("Ipv6CidrBlockAssociationSet") or []
            ipv6_cidrs = [entry.get("Ipv6CidrBlock") for entry in ipv6_sets if entry.get("Ipv6CidrBlock")]

            tags = {t.get("Key", ""): t.get("Value", "") for t in (v.get("Tags") or []) if t.get("Key")}

            normalized.append({
                "vpc_id": vpc_id,
                "cidr_block": cidr_block,
                "ipv6_cidr_blocks": ipv6_cidrs,
                "is_default": bool(v.get("IsDefault", False)),
                "state": v.get("State", ""),
                "tags": tags,
            })
        return normalized

    def _normalize_route_tables(self, raw_rts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized = []
        for rt in raw_rts:
            rt_id = rt.get("RouteTableId", "")
            vpc_id = rt.get("VpcId", "")
            associations = rt.get("Associations") or []

            is_main = any(bool(assoc.get("Main", False)) for assoc in associations)
            associated_subnet_ids = [
                assoc.get("SubnetId")
                for assoc in associations
                if assoc.get("SubnetId") and not assoc.get("Main", False)
            ]

            routes: list[dict[str, Any]] = []
            for r in (rt.get("Routes") or []):
                routes.append({
                    "destination_cidr": r.get("DestinationCidrBlock"),
                    "destination_ipv6_cidr": r.get("DestinationIpv6CidrBlock"),
                    "gateway_id": r.get("GatewayId"),
                    "nat_gateway_id": r.get("NatGatewayId"),
                    "egress_only_gateway_id": r.get("EgressOnlyInternetGatewayId"),
                    "carrier_gateway_id": r.get("CarrierGatewayId"),
                    "transit_gateway_id": r.get("TransitGatewayId"),
                    "vpc_peering_connection_id": r.get("VpcPeeringConnectionId"),
                    "network_interface_id": r.get("NetworkInterfaceId"),
                    "state": (r.get("State") or "active").lower(),
                })

            tags = {t.get("Key", ""): t.get("Value", "") for t in (rt.get("Tags") or []) if t.get("Key")}

            normalized.append({
                "route_table_id": rt_id,
                "vpc_id": vpc_id,
                "is_main": is_main,
                "associated_subnet_ids": associated_subnet_ids,
                "routes": routes,
                "tags": tags,
            })
        return normalized

    def _normalize_internet_gateways(self, raw_igws: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized = []
        for igw in raw_igws:
            igw_id = igw.get("InternetGatewayId", "")
            attachments = igw.get("Attachments") or []
            attached_vpcs: list[str] = []
            normalized_attachments = []

            for att in attachments:
                v_id = att.get("VpcId")
                state = att.get("State", "").lower()
                normalized_attachments.append({
                    "vpc_id": v_id,
                    "state": state,
                })
                if v_id and state == "available":
                    attached_vpcs.append(v_id)

            tags = {t.get("Key", ""): t.get("Value", "") for t in (igw.get("Tags") or []) if t.get("Key")}

            normalized.append({
                "igw_id": igw_id,
                "attachments": normalized_attachments,
                "attached_vpc_ids": attached_vpcs,
                "is_attached": len(attached_vpcs) > 0,
                "tags": tags,
            })
        return normalized

    def _normalize_network_acls(self, raw_nacls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized = []
        for acl in raw_nacls:
            acl_id = acl.get("NetworkAclId", "")
            vpc_id = acl.get("VpcId", "")
            is_default = bool(acl.get("IsDefault", False))
            associated_subnet_ids = [
                assoc.get("SubnetId")
                for assoc in (acl.get("Associations") or [])
                if assoc.get("SubnetId")
            ]

            entries = acl.get("Entries") or []
            ingress_rules: list[dict[str, Any]] = []
            egress_rules: list[dict[str, Any]] = []

            for entry in entries:
                raw_rule_num = entry.get("RuleNumber")
                # In AWS, RuleNumber 32767 is the default implicit deny rule '*'
                rule_num_str = str(raw_rule_num).strip()
                if rule_num_str == "*" or raw_rule_num == 32767:
                    continue

                rule_number = int(raw_rule_num)
                protocol = normalize_protocol(entry.get("Protocol"))
                rule_action = (entry.get("RuleAction") or "deny").lower()
                is_egress = bool(entry.get("Egress", False))
                cidr_block = entry.get("CidrBlock")
                ipv6_cidr_block = entry.get("Ipv6CidrBlock")

                port_range = entry.get("PortRange") or {}
                icmp_type_code = entry.get("IcmpTypeCode") or {}

                from_port = port_range.get("From")
                to_port = port_range.get("To")

                # If ICMP, From/To in PortRange or IcmpTypeCode represents Type/Code
                if protocol in ("1", "58"):
                    if icmp_type_code:
                        from_port = icmp_type_code.get("Type")
                        to_port = icmp_type_code.get("Code")

                rule_dict = {
                    "rule_number": rule_number,
                    "protocol": protocol,
                    "rule_action": rule_action,
                    "egress": is_egress,
                    "cidr_block": cidr_block,
                    "ipv6_cidr_block": ipv6_cidr_block,
                    "from_port": from_port,
                    "to_port": to_port,
                }

                if is_egress:
                    egress_rules.append(rule_dict)
                else:
                    ingress_rules.append(rule_dict)

            # Sort ascending by rule number (1 to 32766)
            ingress_rules.sort(key=lambda r: r["rule_number"])
            egress_rules.sort(key=lambda r: r["rule_number"])

            tags = {t.get("Key", ""): t.get("Value", "") for t in (acl.get("Tags") or []) if t.get("Key")}

            normalized.append({
                "nacl_id": acl_id,
                "vpc_id": vpc_id,
                "is_default": is_default,
                "associated_subnet_ids": associated_subnet_ids,
                "ingress_rules": ingress_rules,
                "egress_rules": egress_rules,
                "implicit_default_action": "deny",
                "tags": tags,
            })
        return normalized

    def _normalize_security_groups(self, raw_sgs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized = []
        for sg in raw_sgs:
            sg_id = sg.get("GroupId", "")
            sg_name = sg.get("GroupName", "")
            vpc_id = sg.get("VpcId", "")
            description = sg.get("Description", "")

            inbound_rules = self._normalize_ip_permissions(sg.get("IpPermissions") or [])
            outbound_rules = self._normalize_ip_permissions(sg.get("IpPermissionsEgress") or [])
            tags = {t.get("Key", ""): t.get("Value", "") for t in (sg.get("Tags") or []) if t.get("Key")}

            normalized.append({
                "group_id": sg_id,
                "group_name": sg_name,
                "vpc_id": vpc_id,
                "description": description,
                "inbound_rules": inbound_rules,
                "outbound_rules": outbound_rules,
                "tags": tags,
            })
        return normalized

    def _normalize_ip_permissions(self, raw_perms: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized = []
        for perm in raw_perms:
            protocol = normalize_protocol(perm.get("IpProtocol"))
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")

            ipv4_cidrs = [
                r.get("CidrIp")
                for r in (perm.get("IpRanges") or [])
                if r.get("CidrIp")
            ]
            ipv6_cidrs = [
                r.get("CidrIpv6")
                for r in (perm.get("Ipv6Ranges") or [])
                if r.get("CidrIpv6")
            ]
            prefix_list_ids = [
                pl.get("PrefixListId")
                for pl in (perm.get("PrefixListIds") or [])
                if pl.get("PrefixListId")
            ]
            referenced_group_ids = [
                pair.get("GroupId")
                for pair in (perm.get("UserIdGroupPairs") or [])
                if pair.get("GroupId")
            ]

            normalized.append({
                "protocol": protocol,
                "from_port": from_port,
                "to_port": to_port,
                "ipv4_cidrs": ipv4_cidrs,
                "ipv6_cidrs": ipv6_cidrs,
                "prefix_list_ids": prefix_list_ids,
                "referenced_group_ids": referenced_group_ids,
            })
        return normalized

    def _normalize_enis(self, raw_enis: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized = []
        for eni in raw_enis:
            eni_id = eni.get("NetworkInterfaceId", "")
            subnet_id = eni.get("SubnetId", "")
            vpc_id = eni.get("VpcId", "")
            status = eni.get("Status", "")

            # Association / Public IP (validated as globally routable public unicast)
            assoc = eni.get("Association") or {}
            raw_public_ip = assoc.get("PublicIp")
            primary_public_ip = raw_public_ip if is_publicly_routable_ipv4(raw_public_ip) else None
            allocation_id = assoc.get("AllocationId")
            elastic_ip = primary_public_ip if (allocation_id and primary_public_ip) else None

            # Private IPs
            private_ips = [
                addr.get("PrivateIpAddress")
                for addr in (eni.get("PrivateIpAddresses") or [])
                if addr.get("PrivateIpAddress")
            ]
            if not private_ips and eni.get("PrivateIpAddress"):
                private_ips.append(eni.get("PrivateIpAddress"))

            # IPv6 Addresses
            assigned_ipv6 = [
                v6.get("Ipv6Address")
                for v6 in (eni.get("Ipv6Addresses") or [])
                if v6.get("Ipv6Address")
            ]
            # Filter globally routable IPv6 addresses
            globally_routable_ipv6 = [
                addr for addr in assigned_ipv6 if is_publicly_routable_ipv6(addr)
            ]

            # Security Groups
            sg_ids = [
                g.get("GroupId")
                for g in (eni.get("Groups") or [])
                if g.get("GroupId")
            ]

            tags = {t.get("Key", ""): t.get("Value", "") for t in (eni.get("Tags") or []) if t.get("Key")}

            normalized.append({
                "eni_id": eni_id,
                "subnet_id": subnet_id,
                "vpc_id": vpc_id,
                "primary_public_ip": primary_public_ip,
                "elastic_ip": elastic_ip,
                "private_ip_addresses": private_ips,
                "assigned_ipv6_addresses": assigned_ipv6,
                "globally_routable_ipv6_addresses": globally_routable_ipv6,
                "security_group_ids": sg_ids,
                "status": status,
                "tags": tags,
            })
        return normalized

    def _normalize_subnets(
        self,
        raw_subnets: list[dict[str, Any]],
        normalized_route_tables: list[dict[str, Any]],
        normalized_nacls: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        normalized = []
        for s in raw_subnets:
            subnet_id = s.get("SubnetId", "")
            vpc_id = s.get("VpcId", "")
            cidr_block = s.get("CidrBlock", "")
            az = s.get("AvailabilityZone", "")
            map_public_ip = bool(s.get("MapPublicIpOnLaunch", False))

            ipv6_sets = s.get("Ipv6CidrBlockAssociationSet") or []
            ipv6_cidrs = [entry.get("Ipv6CidrBlock") for entry in ipv6_sets if entry.get("Ipv6CidrBlock")]

            # 1. Resolve Route Table Association
            resolved_rt_id: str | None = None
            rt_assoc_type: str = "UNRESOLVED"

            # Check explicit association first
            for rt in normalized_route_tables:
                if rt.get("vpc_id") == vpc_id and subnet_id in (rt.get("associated_subnet_ids") or []):
                    resolved_rt_id = rt.get("route_table_id")
                    rt_assoc_type = "EXPLICIT"
                    break

            # Fallback to VPC Main Route Table
            if not resolved_rt_id:
                for rt in normalized_route_tables:
                    if rt.get("vpc_id") == vpc_id and rt.get("is_main"):
                        resolved_rt_id = rt.get("route_table_id")
                        rt_assoc_type = "MAIN"
                        break

            # 2. Resolve Network ACL Association
            resolved_nacl_id: str | None = None
            nacl_assoc_type: str = "UNRESOLVED"

            # Check explicit association first
            for nacl in normalized_nacls:
                if nacl.get("vpc_id") == vpc_id and subnet_id in (nacl.get("associated_subnet_ids") or []):
                    resolved_nacl_id = nacl.get("nacl_id")
                    nacl_assoc_type = "EXPLICIT"
                    break

            # Fallback to VPC Default NACL
            if not resolved_nacl_id:
                for nacl in normalized_nacls:
                    if nacl.get("vpc_id") == vpc_id and nacl.get("is_default"):
                        resolved_nacl_id = nacl.get("nacl_id")
                        nacl_assoc_type = "DEFAULT"
                        break

            tags = {t.get("Key", ""): t.get("Value", "") for t in (s.get("Tags") or []) if t.get("Key")}

            normalized.append({
                "subnet_id": subnet_id,
                "vpc_id": vpc_id,
                "cidr_block": cidr_block,
                "ipv6_cidr_blocks": ipv6_cidrs,
                "availability_zone": az,
                "map_public_ip_on_launch": map_public_ip,
                "route_table_id": resolved_rt_id,
                "route_table_association_type": rt_assoc_type,
                "network_acl_id": resolved_nacl_id,
                "network_acl_association_type": nacl_assoc_type,
                "tags": tags,
            })
        return normalized

    def _normalize_instances(self, raw_instances: list[dict[str, Any]]) -> list[dict[str, Any]]:
        normalized = []
        for inst in raw_instances:
            instance_id = inst.get("InstanceId", "")
            vpc_id = inst.get("VpcId")
            subnet_id = inst.get("SubnetId")
            state_obj = inst.get("State") or {}
            state_name = (state_obj.get("Name") or "unknown").lower()
            instance_type = inst.get("InstanceType", "")

            # Security Groups
            sg_ids = [
                g.get("GroupId")
                for g in (inst.get("SecurityGroups") or [])
                if g.get("GroupId")
            ]

            # Metadata Options (IMDSv2)
            meta_opts = inst.get("MetadataOptions") or {}
            http_tokens = meta_opts.get("HttpTokens")
            http_endpoint = meta_opts.get("HttpEndpoint")
            hop_limit = meta_opts.get("HttpPutResponseHopLimit")
            if hop_limit is not None:
                try:
                    hop_limit = int(hop_limit)
                except (ValueError, TypeError):
                    hop_limit = None

            # Attached ENIs
            raw_enis = inst.get("NetworkInterfaces") or []
            normalized_enis = self._normalize_enis(raw_enis)

            tags = {t.get("Key", ""): t.get("Value", "") for t in (inst.get("Tags") or []) if t.get("Key")}

            normalized.append({
                "instance_id": instance_id,
                "vpc_id": vpc_id,
                "subnet_id": subnet_id,
                "state": state_name,
                "instance_type": instance_type,
                "security_group_ids": sg_ids,
                "network_interfaces": normalized_enis,
                "metadata_options": {
                    "http_tokens": http_tokens,
                    "http_endpoint": http_endpoint,
                    "http_put_response_hop_limit": hop_limit,
                },
                "tags": tags,
            })
        return normalized
