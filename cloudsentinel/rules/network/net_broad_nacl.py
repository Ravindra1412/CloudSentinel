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
    - Preserves first-match semantics: if a 0.0.0.0/0 DENY rule is evaluated before an ALLOW rule,
      traffic from 0.0.0.0/0 is blocked and compliant.
    - Specific-IP DENY rules (e.g. 1.2.3.4/32 DENY) do NOT block 0.0.0.0/0; the remaining world
      traffic continues to subsequent rules.
    - Generates exactly ONE finding per Network ACL, consolidating all exposed management ports
      and their corresponding first matching ALLOW rules.
    - Enriches evidence with associated subnet routing details (has_active_igw_route) without
      claiming confirmed end-to-end EC2 reachability (evaluated separately by NET-005).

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
        "Network ACL contains an ingress rule permitting unrestricted access (0.0.0.0/0) to "
        "remote administration ports (SSH port 22 or RDP port 3389). CIS AWS Foundations Benchmark "
        "Control 5.1 requires ensuring no Network ACLs allow unrestricted ingress to administrative "
        "ports at the subnet boundary."
    )
    remediation = (
        "Replace or remove permissive Network ACL ingress rules allowing 0.0.0.0/0 on ports 22 and 3389: "
        "aws ec2 replace-network-acl-entry --network-acl-id <nacl-id> --rule-number <num> "
        "--protocol tcp --port-range From=22,To=22 --cidr-block <trusted-cidr> --rule-action allow"
    )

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
            List of Finding objects for any Network ACLs exposing ports 22 or 3389 to 0.0.0.0/0.
        """
        findings: list[Finding] = []
        is_valid, network_acls, region = validate_nacl_evidence(
            self.rule_id, collected_data, execution_summary
        )
        if not is_valid:
            return []

        # Optional routing context evidence for informational enrichment
        subnets = collected_data.get("subnets")
        route_tables = collected_data.get("route_tables")
        internet_gateways = collected_data.get("internet_gateways")
        cat_status = collected_data.get("category_status") or {}

        # Routing evidence is considered complete and reliable only if all supporting categories completed cleanly
        routing_evidence_complete = (
            isinstance(subnets, list)
            and isinstance(route_tables, list)
            and isinstance(internet_gateways, list)
            and cat_status.get("subnets") == "COMPLETE"
            and cat_status.get("route_tables") == "COMPLETE"
            and cat_status.get("internet_gateways") == "COMPLETE"
        )

        target_ports = [22, 3389]

        for nacl in network_acls:
            # Validate individual resource structure
            if not isinstance(nacl, dict) or not nacl.get("nacl_id"):
                if execution_summary is not None:
                    execution_summary.status = ScanStatus.PARTIAL
                    err_msg = f"{self.rule_id}: Encountered malformed Network ACL entry: {nacl}"
                    if err_msg not in execution_summary.errors:
                        execution_summary.errors.append(err_msg)
                continue

            nacl_id = str(nacl.get("nacl_id"))
            vpc_id = str(nacl.get("vpc_id") or "unknown")
            associated_subnets = nacl.get("associated_subnet_ids") or []
            if not isinstance(associated_subnets, list):
                associated_subnets = []

            raw_ingress_rules = nacl.get("ingress_rules") or []
            if not isinstance(raw_ingress_rules, list):
                if execution_summary is not None:
                    execution_summary.status = ScanStatus.PARTIAL
                    err_msg = f"{self.rule_id}: Network ACL '{nacl_id}' has malformed ingress_rules payload."
                    if err_msg not in execution_summary.errors:
                        execution_summary.errors.append(err_msg)
                continue

            # Filter valid numbered ingress rules and sort ascending by integer rule_number
            sorted_ingress: list[dict[str, Any]] = []
            for r in raw_ingress_rules:
                if not isinstance(r, dict):
                    continue
                raw_num = r.get("rule_number")
                try:
                    num_int = int(raw_num)
                except (ValueError, TypeError):
                    continue
                sorted_ingress.append({**r, "_num": num_int})

            sorted_ingress.sort(key=lambda r: r["_num"])

            # Evaluate each target administration port under strict ascending first-match semantics
            exposed_ports_map: dict[int, dict[str, Any]] = {}

            for port in target_ports:
                for rule in sorted_ingress:
                    proto = str(rule.get("protocol") or "-1").lower().strip()
                    # Port 22 and 3389 are TCP services; rules must match TCP (6) or All Traffic (-1)
                    if proto not in ("-1", "6", "tcp"):
                        continue

                    from_p = rule.get("from_port")
                    to_p = rule.get("to_port")

                    # Port interval match
                    port_matches = False
                    if proto == "-1" and from_p is None and to_p is None:
                        port_matches = True
                    elif from_p is not None and to_p is not None:
                        try:
                            fp_int = int(from_p)
                            tp_int = int(to_p)
                            if fp_int <= port <= tp_int:
                                port_matches = True
                        except (ValueError, TypeError):
                            pass

                    if not port_matches:
                        continue

                    cidr = str(rule.get("cidr_block") or "").strip()
                    action = str(rule.get("rule_action") or "deny").lower().strip()

                    # First match for 0.0.0.0/0 determines exposure:
                    if cidr == "0.0.0.0/0":
                        if action == "deny":
                            # World DENY matched first: traffic from 0.0.0.0/0 is blocked for this port
                            break
                        elif action == "allow":
                            # World ALLOW matched: port is exposed to the world by this rule
                            exposed_ports_map[port] = {
                                "rule_number": rule["_num"],
                                "protocol": proto,
                                "from_port": from_p,
                                "to_port": to_p,
                                "cidr_block": cidr,
                                "rule_action": "allow",
                            }
                            break
                    # Rules for specific IPs (e.g. 1.2.3.4/32) do not cover 0.0.0.0/0 and do not stop evaluation

            if exposed_ports_map:
                # Resolve has_active_igw_route context:
                # - True: Confirmed true (at least one associated subnet has an active route to an attached IGW)
                # - False: Confirmed false (routing evidence complete, and no associated subnet routes to an IGW)
                # - None: Incomplete/unknown routing evidence
                has_active_igw_route: bool | None = None
                if routing_evidence_complete:
                    if not associated_subnets:
                        has_active_igw_route = False
                    else:
                        has_active_igw_route = False
                        for sub_id in associated_subnets:
                            rt = resolve_subnet_route_table(sub_id, vpc_id, route_tables)  # type: ignore[arg-type]
                            if rt:
                                for r_entry in (rt.get("routes") or []):
                                    if (
                                        r_entry.get("destination_cidr") == "0.0.0.0/0"
                                        and str(r_entry.get("state") or "").lower() == "active"
                                    ):
                                        gw = str(r_entry.get("gateway_id") or "")
                                        if gw.startswith("igw-"):
                                            for igw in internet_gateways:  # type: ignore[union-attr]
                                                if igw.get("igw_id") == gw:
                                                    if vpc_id in (igw.get("attached_vpc_ids") or []):
                                                        has_active_igw_route = True
                                                        break
                            if has_active_igw_route is True:
                                break
                else:
                    has_active_igw_route = None

                exposed_port_list = sorted(exposed_ports_map.keys())
                violating_rules = [exposed_ports_map[p] for p in exposed_port_list]
                ports_str = "/".join(str(p) for p in exposed_port_list)
                resource_arn = f"arn:aws:ec2:{region}::network-acl/{nacl_id}"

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
                                f"(0.0.0.0/0) to remote administration port(s) {ports_str} across "
                                f"{len(violating_rules)} rule(s)."
                            ),
                        },
                        remediation_override=(
                            f"Modify Network ACL '{nacl_id}' in VPC '{vpc_id}' to remove or restrict 0.0.0.0/0 "
                            f"ingress rules for remote administration port(s) {ports_str}: "
                            f"aws ec2 replace-network-acl-entry --network-acl-id {nacl_id} --rule-number "
                            f"{violating_rules[0]['rule_number']} --protocol tcp --port-range From={exposed_port_list[0]},To={exposed_port_list[0]} "
                            f"--cidr-block <trusted-cidr> --rule-action allow"
                        ),
                    )
                )

        if execution_summary is not None:
            execution_summary.add_success()

        return findings
