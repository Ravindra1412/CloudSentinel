"""
NET-008: Network ACL Remote Administration Ingress Assessment Rule.

Evaluates whether Network ACLs allow unrestricted public ingress (0.0.0.0/0) to remote
server administration ports (SSH port 22 and RDP port 3389).

CIS AWS Foundations Benchmark v1.4.0 Control 5.1:
    "Ensure no Network ACLs allow ingress from 0.0.0.0/0 to remote server administration ports."

Network ACLs act as a stateless subnet perimeter firewall. Permitting unrestricted ingress
to administration ports creates exposure at the subnet boundary, undermining defense-in-depth
even if individual Security Groups restrict access.

EVALUATION SEMANTICS:
    - Evaluates numbered ingress rules in strict ascending numerical order (1 to 32766).
    - Preserves first-match semantics: if a 0.0.0.0/0 or ::/0 DENY rule is evaluated before an ALLOW rule,
      traffic from that address family is blocked and compliant.
    - Evaluates IPv4 (0.0.0.0/0) and IPv6 (::/0) independently per target administration port.
    - Specific-IP or narrower CIDR DENY rules (e.g. 1.2.3.4/32 or 2001:db8::/32 DENY) do NOT block 0.0.0.0/0 or ::/0;
      the remaining world traffic continues to subsequent rules.
    - Generates exactly ONE finding per Network ACL, consolidating all exposed management ports
      and their corresponding first matching ALLOW rules.
    - Enriches evidence with associated subnet routing details (has_active_igw_route) for IPv4 and IPv6 default routes
      without claiming confirmed end-to-end EC2 reachability (evaluated separately by NET-005).

READ-ONLY GUARANTEE:
    This rule performs in-memory evaluation of normalized Network ACL and routing data
    collected by NetworkCollector. Zero AWS API calls or mutations are performed.
"""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule
from cloudsentinel.rules.network.common import validate_nacl_evidence
from cloudsentinel.rules.network.evaluator import resolve_subnet_route_table


class NetworkBroadNaclRule(BaseRule):
    """Evaluates whether Network ACLs permit unrestricted 0.0.0.0/0 ingress to SSH/RDP ports."""

    rule_id = "NET-008"
    title = "Network ACL Allows Unrestricted Inbound Remote Administration (Port 22/3389)"
    service = "ec2"
    severity = Severity.HIGH
    cis_id = "5.1"
    description = (
        "Network ACL contains an ingress rule permitting unrestricted access (0.0.0.0/0 or ::/0) to "
        "remote administration ports (SSH port 22 or RDP port 3389). CIS AWS Foundations Benchmark "
        "Control 5.1 requires ensuring no Network ACLs allow unrestricted ingress to administrative "
        "ports at the subnet boundary."
    )
    remediation = (
        "Replace or remove permissive Network ACL ingress rules allowing 0.0.0.0/0 or ::/0 on ports 22 and 3389: "
        "aws ec2 replace-network-acl-entry --network-acl-id <nacl-id> --rule-number <num> "
        "--protocol tcp --port-range From=22,To=22 --cidr-block <trusted-cidr> --rule-action allow"
    )

    @staticmethod
    def _matches_port(rule: dict[str, Any], port: int) -> bool:
        """Check whether a Network ACL rule covers the target TCP port."""
        proto = str(rule.get("protocol") or "-1").lower().strip()
        if proto not in ("-1", "6", "tcp"):
            return False
        from_p = rule.get("from_port")
        to_p = rule.get("to_port")
        if proto == "-1" and from_p is None and to_p is None:
            return True
        if from_p is not None and to_p is not None:
            try:
                fp_int = int(from_p)
                tp_int = int(to_p)
                return fp_int <= port <= tp_int
            except (ValueError, TypeError):
                return False
        return False

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate ingress rules across all collected Network ACLs for unrestricted remote admin ports.

        Args:
            collected_data: Dict returned by NetworkCollector.
            execution_summary: Optional ExecutionSummary tracking check execution stats and status.

        Returns:
            List of Finding objects for any Network ACLs exposing ports 22 or 3389 to 0.0.0.0/0 or ::/0.
        """
        findings: list[Finding] = []
        is_valid, network_acls, region = validate_nacl_evidence(
            self.rule_id, collected_data, execution_summary
        )
        if not is_valid:
            return []

        unassessed_items: list[str] = []

        cat_status = collected_data.get("category_status", {}).get("network_acls")
        if cat_status == "PARTIAL":
            unassessed_items.append("category:network_acls:partial_collection")

        # Optional routing context evidence for informational enrichment
        subnets = collected_data.get("subnets")
        route_tables = collected_data.get("route_tables")
        internet_gateways = collected_data.get("internet_gateways")
        full_cat_status = collected_data.get("category_status") or {}

        # Routing evidence is considered complete and reliable only if all supporting categories completed cleanly
        routing_evidence_complete = (
            isinstance(subnets, list)
            and isinstance(route_tables, list)
            and isinstance(internet_gateways, list)
            and full_cat_status.get("subnets") == "COMPLETE"
            and full_cat_status.get("route_tables") == "COMPLETE"
            and full_cat_status.get("internet_gateways") == "COMPLETE"
        )

        target_ports = [22, 3389]

        for idx, nacl in enumerate(network_acls):
            # Validate individual resource structure
            if not isinstance(nacl, dict) or not nacl.get("nacl_id"):
                unassessed_items.append(f"network_acls:index_{idx}:malformed_entry")
                continue

            nacl_id = str(nacl.get("nacl_id"))
            vpc_id = str(nacl.get("vpc_id") or "unknown")
            associated_subnets = nacl.get("associated_subnet_ids") or []
            if not isinstance(associated_subnets, list):
                associated_subnets = []

            raw_ingress_rules = nacl.get("ingress_rules")
            if raw_ingress_rules is None:
                if "ingress_rules" in nacl:
                    unassessed_items.append(f"network_acl:{nacl_id}:ingress_rules_null")
                raw_ingress_rules = []
            elif not isinstance(raw_ingress_rules, list):
                unassessed_items.append(f"network_acl:{nacl_id}:ingress_rules_not_list")
                continue

            # Filter valid numbered ingress rules and sort ascending by integer rule_number
            sorted_ingress: list[dict[str, Any]] = []
            for r_idx, r in enumerate(raw_ingress_rules):
                if not isinstance(r, dict):
                    unassessed_items.append(f"network_acl:{nacl_id}:rule_{r_idx}:not_dict")
                    continue
                raw_num = r.get("rule_number")
                try:
                    num_int = int(raw_num)
                except (ValueError, TypeError):
                    unassessed_items.append(f"network_acl:{nacl_id}:rule_{r_idx}:invalid_number")
                    continue
                sorted_ingress.append({**r, "_num": num_int})

            sorted_ingress.sort(key=lambda r: r["_num"])

            # Evaluate each target administration port under strict ascending first-match semantics.
            # IPv4 (0.0.0.0/0) and IPv6 (::/0) evaluate independently per port.
            exposed_ports: set[int] = set()
            violating_rules_by_number: dict[int, dict[str, Any]] = {}

            for port in target_ports:
                ipv4_decided = False
                ipv6_decided = False

                for rule in sorted_ingress:
                    if not self._matches_port(rule, port):
                        continue

                    proto = str(rule.get("protocol") or "-1").lower().strip()
                    from_p = rule.get("from_port")
                    to_p = rule.get("to_port")
                    action = str(rule.get("rule_action") or "deny").lower().strip()
                    cidr_v4 = str(rule.get("cidr_block") or "").strip()
                    cidr_v6 = str(rule.get("ipv6_cidr_block") or "").strip()
                    r_num = rule["_num"]

                    # IPv4 evaluation
                    if not ipv4_decided and cidr_v4:
                        if cidr_v4 == "0.0.0.0/0":
                            if action == "deny":
                                ipv4_decided = True
                            elif action == "allow":
                                ipv4_decided = True
                                exposed_ports.add(port)
                                if r_num not in violating_rules_by_number:
                                    violating_rules_by_number[r_num] = {
                                        "rule_number": r_num,
                                        "protocol": proto,
                                        "from_port": from_p,
                                        "to_port": to_p,
                                        "cidr_block": cidr_v4,
                                        "rule_action": "allow",
                                    }

                    # IPv6 evaluation
                    if not ipv6_decided and cidr_v6:
                        if cidr_v6 == "::/0":
                            if action == "deny":
                                ipv6_decided = True
                            elif action == "allow":
                                ipv6_decided = True
                                exposed_ports.add(port)
                                if r_num not in violating_rules_by_number:
                                    violating_rules_by_number[r_num] = {
                                        "rule_number": r_num,
                                        "protocol": proto,
                                        "from_port": from_p,
                                        "to_port": to_p,
                                        "ipv6_cidr_block": cidr_v6,
                                        "rule_action": "allow",
                                    }
                                else:
                                    violating_rules_by_number[r_num]["ipv6_cidr_block"] = cidr_v6

                    if ipv4_decided and ipv6_decided:
                        break

            if exposed_ports:
                # Resolve has_active_igw_route context:
                # - True: Confirmed true (at least one associated subnet has an active route to an attached IGW)
                # - False: Confirmed false (routing evidence complete, and no associated subnet routes to an IGW)
                # - None: Incomplete/unknown routing evidence
                has_active_igw_route: bool | None = None
                routing_indeterminate = False
                if routing_evidence_complete:
                    if not associated_subnets:
                        has_active_igw_route = False
                    else:
                        has_active_igw_route = False
                        for sub_id in associated_subnets:
                            rt = resolve_subnet_route_table(sub_id, vpc_id, route_tables)  # type: ignore[arg-type]
                            if rt is None:
                                continue

                            raw_routes = rt.get("routes") or []
                            if not isinstance(raw_routes, list):
                                unassessed_items.append(f"route_table:{rt.get('route_table_id')}:routes_not_list")
                                routing_indeterminate = True
                                continue

                            for r_entry in raw_routes:
                                if not isinstance(r_entry, dict):
                                    unassessed_items.append(f"route_table:{rt.get('route_table_id')}:malformed_route_entry")
                                    routing_indeterminate = True
                                    continue

                                dest_v4 = r_entry.get("destination_cidr") or r_entry.get("destination_cidr_block")
                                dest_v6 = r_entry.get("destination_ipv6_cidr") or r_entry.get("destination_ipv6_cidr_block")
                                is_default_route = dest_v4 == "0.0.0.0/0" or dest_v6 == "::/0"
                                if (
                                    is_default_route
                                    and str(r_entry.get("state") or "").lower() == "active"
                                ):
                                    gw = str(r_entry.get("gateway_id") or "")
                                    if gw.startswith("igw-"):
                                        for igw in internet_gateways:  # type: ignore[union-attr]
                                            if not isinstance(igw, dict):
                                                unassessed_items.append("internet_gateways:malformed_entry")
                                                routing_indeterminate = True
                                                continue
                                            if igw.get("igw_id") == gw:
                                                if vpc_id in (igw.get("attached_vpc_ids") or []):
                                                    has_active_igw_route = True
                                                    break
                                if has_active_igw_route is True:
                                    break
                            if has_active_igw_route is True:
                                break

                        if has_active_igw_route is not True and routing_indeterminate:
                            has_active_igw_route = None
                else:
                    has_active_igw_route = None

                exposed_port_list = sorted(exposed_ports)
                violating_rules = [
                    violating_rules_by_number[num]
                    for num in sorted(violating_rules_by_number.keys())
                ]
                ports_str = "/".join(str(p) for p in exposed_port_list)
                resource_arn = f"arn:aws:ec2:{region}::network-acl/{nacl_id}"

                first_viol = violating_rules[0]
                first_rule_num = first_viol.get("rule_number")
                first_port = exposed_port_list[0]
                if first_viol.get("ipv6_cidr_block") and not first_viol.get("cidr_block"):
                    cidr_flag = "--ipv6-cidr-block <trusted-ipv6-cidr>"
                else:
                    cidr_flag = "--cidr-block <trusted-cidr>"

                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        evidence={
                            "nacl_id": nacl_id,
                            "vpc_id": vpc_id,
                            "region": region,
                            "associated_subnets": associated_subnets,
                            "has_active_igw_route": has_active_igw_route,
                            "exposed_ports": exposed_port_list,
                            "violating_rules": violating_rules,
                            "compliance_standard": "CIS AWS Foundations Benchmark v1.4.0 Control 5.1",
                            "routing_note": (
                                "This check audits Network ACL configuration compliance under CIS Control 5.1. "
                                "The has_active_igw_route field indicates whether associated subnets route to an "
                                "Internet Gateway, but does not infer confirmed end-to-end EC2 reachability (which "
                                "is evaluated separately by NET-005)."
                            ),
                            "details": (
                                f"Network ACL '{nacl_id}' in VPC '{vpc_id}' allows unrestricted public ingress "
                                f"(0.0.0.0/0 or ::/0) to remote administration port(s) {ports_str} across "
                                f"{len(violating_rules)} rule(s)."
                            ),
                        },
                        remediation_override=(
                            f"Modify Network ACL '{nacl_id}' in VPC '{vpc_id}' to remove or restrict unrestricted "
                            f"ingress rules for remote administration port(s) {ports_str}: "
                            f"aws ec2 replace-network-acl-entry --network-acl-id {nacl_id} --rule-number "
                            f"{first_rule_num} --protocol tcp --port-range From={first_port},To={first_port} "
                            f"{cidr_flag} --rule-action allow"
                        ),
                    )
                )

        if unassessed_items and execution_summary is not None:
            execution_summary.status = ScanStatus.PARTIAL
            diag_msg = (
                f"{self.rule_id}: {len(unassessed_items)} item(s) could not be fully assessed "
                f"(incomplete inventory, malformed structure, or indeterminate routing): "
                f"{', '.join(unassessed_items[:5])}"
            )
            execution_summary.errors.append(diag_msg)

        return findings
