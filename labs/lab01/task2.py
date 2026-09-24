import os
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.formatting import print_student_header
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

USERS = {
    "security_chief": {
        "role": "security_officer",
        "clearance": 4,
        "department": "Security",
        "active": True,
    },
    "network_admin": {
        "role": "network_admin",
        "clearance": 3,
        "department": "Network",
        "active": True,
    },
    "help_desk": {
        "role": "support",
        "clearance": 1,
        "department": "Support",
        "active": True,
    },
    "auditor_ext": {
        "role": "auditor",
        "clearance": 3,
        "department": "Audit",
        "active": True,
    },
    "temp_worker": {
        "role": "temporary",
        "clearance": 1,
        "department": "Temp",
        "active": False,
    },
}

RESOURCES = [
    ("incident_reports", 4),
    ("network_topology", 3),
    ("user_manual", 1),
    ("vulnerability_scans", 3),
    ("root_access", 4),
    ("help_tickets", 1),
    ("penetration_tests", 4),
    ("firewall_rules", 3),
    ("software_licenses", 2),
    ("faq_docs", 1),
]

SECURITY_LEVELS = ("Unrestricted", "Limited", "Sensitive", "Classified")

BLOCKED_USERS = {"temp_worker", "fired_employee", "compromised_acc"}


def print_resources(resources, security_levels):
    print("Ресурси системи:")
    for name, level in resources:
        level_name = security_levels[level - 1]
        print(f"  {name:<22} рівень {level} ({level_name})")


def check_access(username, resource_level, users, blocked_users):

    if username not in users:
        return "DENY", "User not found"

    if username in blocked_users:
        return "DENY", "User is blocked"

    user = users[username]

    if not user["active"]:
        return "DENY", "Account inactive"

    if user["clearance"] >= resource_level:
        return "ALLOW", ""

    return "DENY", "Insufficient clearance"


def run_access_checks(users, resources, blocked_users):
    for username in users:
        for resource_name, resource_level in resources:
            decision, reason = check_access(
                username, resource_level, users, blocked_users
            )
            if decision == "ALLOW":
                print(f"user={username} resource={resource_name} -> ALLOW")
            else:
                line = f"user={username} resource={resource_name} -> DENY"
                print(f"{line} ({reason})")


def main():
    print_student_header(STUDENT_NAME, GROUP_NAME, VARIANT_NUMBER)

    print_resources(RESOURCES, SECURITY_LEVELS)
    print()
    run_access_checks(USERS, RESOURCES, BLOCKED_USERS)


if __name__ == "__main__":
    main()
