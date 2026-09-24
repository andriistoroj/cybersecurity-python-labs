import os
import random
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from shared.formatting import print_student_header
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

PASSWORDS = [
    "UserPass1!",
    "temp",
    "Cyber$ecur1ty",
    "guest",
    "P0w3rful@Pass",
    "login",
    "Defens3#2023",
    "abc123",
    "Elit3@Secur",
    "demo",
]

CRITERIA = {
    "min_length": 9,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

FORBIDDEN_PASSWORDS = {"temp", "guest", "login", "demo", "abc123", "user"}

DUPLICATES_TO_ADD = 3


def add_random_duplicates(passwords, count=DUPLICATES_TO_ADD):

    indices = random.sample(range(len(passwords)), count)
    for index in indices:
        passwords.append(passwords[index])
    return passwords


def _character_classes(password):
    has_digit = any(ch.isdigit() for ch in password)
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_special = any(not ch.isalnum() for ch in password)
    return has_digit, has_upper, has_lower, has_special


def classify_password(password, criteria, forbidden_passwords, all_passwords):
    min_length = criteria["min_length"]

    if password in forbidden_passwords or len(password) < min_length:
        return "Заборонений"

    has_digit, has_upper, has_lower, has_special = _character_classes(password)
    meets_all_criteria = has_digit and has_upper and has_special

    if meets_all_criteria:
        if len(password) < min_length + 4:
            return "Сильний"
        if all_passwords.count(password) == 1:
            return "Дуже сильний"
        return "Сильний"

    classes_present = sum([has_digit, has_upper, has_lower, has_special])
    if classes_present >= 2:
        return "Середній"
    return "Слабкий"


def analyze_passwords(passwords, criteria, forbidden_passwords):
    results = []
    for password in passwords:
        level = classify_password(
            password, criteria, forbidden_passwords, passwords
        )
        results.append((password, len(password), level))
    return results


def print_results_table(results):
    print(f"{'Пароль':<18}{'Довжина':<10}{'Рівень надійності':<20}")
    print("-" * 48)
    for password, length, level in results:
        print(f"{password:<18}{length:<10}{level:<20}")


def main():
    print_student_header(STUDENT_NAME, GROUP_NAME, VARIANT_NUMBER)

    passwords = list(PASSWORDS)
    add_random_duplicates(passwords)

    results = analyze_passwords(passwords, CRITERIA, FORBIDDEN_PASSWORDS)
    print_results_table(results)


if __name__ == "__main__":
    main()
