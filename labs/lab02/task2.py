from __future__ import annotations

import argparse
import csv
import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger("firewall_audit")

OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4 = rf"{OCTET}(?:\.{OCTET}){{3}}"
MASK = r"(?:3[0-2]|[12]?\d)"
ADDRESS_PATTERN = re.compile(rf"{IPV4}(?:/{MASK})?")
PORT_PATTERN = re.compile(r"\d{1,5}")

ANY = "ANY"
ALLOWED_ACTIONS = {"ALLOW", "DENY"}
OPEN_SOURCE = "0.0.0.0/0"
SENSITIVE_PORTS = {
    "22": "SSH",
    "23": "Telnet",
    "3389": "RDP",
    "445": "SMB",
}
REQUIRED_FIELDS = ("id", "source", "destination", "port", "action")


class RulesFileError(Exception):
    pass


@dataclass
class FirewallRule:
    rule_id: int
    source: str
    destination: str
    port: str
    action: str
    errors: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return not self.errors

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.source, self.destination, self.port)

    def describe(self) -> str:
        return f"{self.action} {self.source} -> {self.destination}:{self.port}"

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.rule_id,
            "source": self.source,
            "destination": self.destination,
            "port": self.port,
            "action": self.action,
        }


@dataclass
class AuditResult:
    total: int = 0
    invalid: list[FirewallRule] = field(default_factory=list)
    duplicates: list[tuple[FirewallRule, FirewallRule]] = field(
        default_factory=list
    )
    conflicts: list[tuple[FirewallRule, FirewallRule]] = field(
        default_factory=list
    )
    high_risk: list[tuple[FirewallRule, list[str]]] = field(
        default_factory=list
    )
    cleaned: list[FirewallRule] = field(default_factory=list)


def is_any(value: str) -> bool:
    return value.upper() == ANY


def validate_address(value: str, label: str) -> str | None:
    """Повернути текст помилки або None, якщо адреса коректна."""
    if is_any(value) or ADDRESS_PATTERN.fullmatch(value):
        return None
    return f"{label} '{value}' is not a valid IPv4 address/CIDR"


def validate_port(value: str) -> str | None:
    if is_any(value):
        return None
    if PORT_PATTERN.fullmatch(value) and 1 <= int(value) <= 65535:
        return None
    return f"port '{value}' is not ANY or a number 1-65535"


def build_rule(raw: object, index: int) -> FirewallRule:
    """Побудувати правило із сирого запису та зібрати всі помилки."""
    if not isinstance(raw, dict):
        return FirewallRule(index, "", "", "", "", ["record is not an object"])
    errors = [
        f"missing field '{name}'"
        for name in REQUIRED_FIELDS
        if name not in raw
    ]
    raw_id = raw.get("id", index)
    try:
        rule_id = int(raw_id)
    except (TypeError, ValueError):
        rule_id = index
        errors.append(f"id '{raw_id}' is not an integer")
    source = str(raw.get("source", "")).strip()
    destination = str(raw.get("destination", "")).strip()
    port = str(raw.get("port", "")).strip()
    action = str(raw.get("action", "")).strip().upper()
    if "source" in raw and (err := validate_address(source, "source")):
        errors.append(err)
    if "destination" in raw and (
        err := validate_address(destination, "destination")
    ):
        errors.append(err)
    if "port" in raw and (err := validate_port(port)):
        errors.append(err)
    if "action" in raw and action not in ALLOWED_ACTIONS:
        errors.append(f"action '{action}' must be ALLOW or DENY")
    if is_any(port):
        port = ANY
    return FirewallRule(rule_id, source, destination, port, action, errors)


def load_rules(path: Path) -> list[FirewallRule]:
    if not path.is_file():
        raise RulesFileError(f"Rules file not found: {path}")
    suffix = path.suffix.lower()
    try:
        with path.open(encoding="utf-8", newline="") as handle:
            if suffix == ".json":
                data = json.load(handle)
            elif suffix == ".csv":
                data = list(csv.DictReader(handle))
            else:
                raise RulesFileError(
                    f"Unsupported file type '{suffix}' (use .json/.csv)"
                )
    except json.JSONDecodeError as exc:
        raise RulesFileError(f"Invalid JSON in {path}: {exc}") from exc
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise RulesFileError(f"Cannot read {path}: {exc}") from exc
    if not isinstance(data, list):
        raise RulesFileError("Top-level JSON value must be a list of rules")
    return [
        build_rule(item, number) for number, item in enumerate(data, start=1)
    ]


def find_duplicates_and_conflicts(
    rules: list[FirewallRule],
) -> tuple[
    list[tuple[FirewallRule, FirewallRule]],
    list[tuple[FirewallRule, FirewallRule]],
]:
    groups: defaultdict[tuple[str, str, str], list[FirewallRule]] = (
        defaultdict(list)
    )
    for rule in rules:
        groups[rule.key].append(rule)

    duplicates: list[tuple[FirewallRule, FirewallRule]] = []
    conflicts: list[tuple[FirewallRule, FirewallRule]] = []
    for group in groups.values():
        first_by_action: dict[str, FirewallRule] = {}
        for rule in group:
            original = first_by_action.get(rule.action)
            if original is None:
                first_by_action[rule.action] = rule
            else:
                duplicates.append((rule, original))
        if len(first_by_action) > 1:
            conflicts.append(
                (first_by_action["ALLOW"], first_by_action["DENY"])
            )
    return duplicates, conflicts


def risk_reasons(rule: FirewallRule) -> list[str]:
    if rule.action != "ALLOW":
        return []
    reasons = []
    if is_any(rule.port):
        reasons.append("Unlimited exposure (port ANY)")
    if rule.source == OPEN_SOURCE or is_any(rule.source):
        reasons.append("Open to any source")
        if rule.port in SENSITIVE_PORTS:
            service = SENSITIVE_PORTS[rule.port]
            reasons.append(f"{service} publicly accessible")
    return reasons


def audit_rules(
    rules: list[FirewallRule], check_conflicts: bool
) -> AuditResult:
    result = AuditResult(total=len(rules))
    valid = []
    for rule in rules:
        if rule.is_valid:
            valid.append(rule)
        else:
            result.invalid.append(rule)

    duplicates, conflicts = find_duplicates_and_conflicts(valid)
    result.duplicates = duplicates
    if check_conflicts:
        result.conflicts = conflicts

    duplicate_objects = {id(dup) for dup, _ in duplicates}
    result.cleaned = [
        rule for rule in valid if id(rule) not in duplicate_objects
    ]

    for rule in result.cleaned:
        reasons = risk_reasons(rule)
        if reasons:
            result.high_risk.append((rule, reasons))
    return result


def print_report(result: AuditResult, check_conflicts: bool) -> None:
    print("=== Firewall Configuration Audit Report ===")
    print(f"Invalid Rules      : {len(result.invalid)}")
    if check_conflicts:
        print(f"Conflicting Rules  : {len(result.conflicts)} conflicts found")
    else:
        print("Conflicting Rules  : skipped (use --check-conflicts)")
    print(f"Duplicate Rules    : {len(result.duplicates)} duplicates found")
    print(
        f"High-Risk Rules    : {len(result.high_risk)} dangerous ALLOW rules"
    )
    print("\n=== Critical Findings ===")
    for rule in result.invalid:
        print(f"[INVALID] Rule #{rule.rule_id}: {'; '.join(rule.errors)}")
    for dup, original in result.duplicates:
        print(
            f"[DUPLICATE] Rule #{dup.rule_id} "
            f"duplicates Rule #{original.rule_id}"
        )
    for allow, deny in result.conflicts:
        print(
            f"[CONFLICT] Rule #{allow.rule_id} ({allow.describe()}) "
            f"conflicts with Rule #{deny.rule_id} ({deny.describe()})"
        )
    for rule, reasons in result.high_risk:
        reasons_text = "; ".join(reasons)
        print(
            f"[HIGH-RISK] Rule #{rule.rule_id}: "
            f"{rule.describe()} ({reasons_text})"
        )


def log_findings(result: AuditResult) -> None:
    for rule in result.invalid:
        logger.error(
            "Invalid rule #%s: %s", rule.rule_id, "; ".join(rule.errors)
        )
    for dup, original in result.duplicates:
        logger.warning(
            "Rule #%s duplicates rule #%s", dup.rule_id, original.rule_id
        )
    for allow, deny in result.conflicts:
        logger.warning(
            "Rule #%s conflicts with rule #%s", allow.rule_id, deny.rule_id
        )
    for rule, reasons in result.high_risk:
        logger.warning(
            "High-risk rule #%s: %s", rule.rule_id, "; ".join(reasons)
        )


def build_report(result: AuditResult, source_file: Path) -> dict[str, object]:
    return {
        "source_file": str(source_file),
        "summary": {
            "total_rules": result.total,
            "invalid": len(result.invalid),
            "duplicates": len(result.duplicates),
            "conflicts": len(result.conflicts),
            "high_risk": len(result.high_risk),
            "cleaned_rules": len(result.cleaned),
        },
        "invalid": [
            {**rule.to_dict(), "errors": rule.errors}
            for rule in result.invalid
        ],
        "duplicates": [
            {"rule": dup.rule_id, "duplicate_of": orig.rule_id}
            for dup, orig in result.duplicates
        ],
        "conflicts": [
            {
                "allow_rule": a.rule_id,
                "deny_rule": d.rule_id,
                "key": list(a.key),
            }
            for a, d in result.conflicts
        ],
        "high_risk": [
            {**rule.to_dict(), "reasons": reasons}
            for rule, reasons in result.high_risk
        ],
    }


def write_json(path: Path, payload: object) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
    except OSError as exc:
        raise RulesFileError(f"Cannot write {path}: {exc}") from exc


def configure_logging(level: str, log_file: Path | None) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    logging.basicConfig(
        level=getattr(logging, level.upper()),
        format="[%(levelname)s] %(message)s",
        handlers=handlers,
        force=True,
    )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rules-file", type=Path, required=True, help="JSON/CSV з правилами"
    )
    parser.add_argument("--output", type=Path, help="JSON-звіт аудиту")
    parser.add_argument(
        "--cleaned-output", type=Path, help="JSON з очищеним списком правил"
    )
    parser.add_argument(
        "--check-conflicts",
        action="store_true",
        help="шукати суперечливі правила (ALLOW vs DENY)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        type=str.upper,
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
    )
    parser.add_argument(
        "--log-file", type=Path, help="додатково писати журнал у файл"
    )


def run_analysis(args: argparse.Namespace) -> int:
    configure_logging(args.log_level, args.log_file)
    rules_file: Path = args.rules_file
    output = args.output or rules_file.with_name("fw_audit_report.json")
    cleaned_output = args.cleaned_output or output.with_name(
        f"{output.stem}_cleaned.json"
    )

    try:
        logger.info("Parsing firewall rules from %s...", rules_file)
        rules = load_rules(rules_file)
        logger.info(
            "Total rules parsed: %d. Validating IP syntax and rule logic...",
            len(rules),
        )
        result = audit_rules(rules, args.check_conflicts)
        print_report(result, args.check_conflicts)
        log_findings(result)
        write_json(output, build_report(result, rules_file))
        write_json(cleaned_output, [rule.to_dict() for rule in result.cleaned])
    except RulesFileError as exc:
        logger.error("%s", exc)
        return 2
    logger.info("Security report successfully exported to %s", output)
    logger.info("Cleaned rules saved to %s", cleaned_output)
    return 0
