import os
import sys

sys.path.append(
    os.path.abspath(os.path.join(os.path.dirname(__file__), "../../"))
)

from labs.lab01 import task1, task2, task3
from shared.formatting import print_student_header
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main():
    print("=" * 70)
    print_student_header(STUDENT_NAME, GROUP_NAME, VARIANT_NUMBER)
    print("=" * 70)

    print("\n### Завдання 1: Аналізатор надійності паролів ###\n")
    task1.main()

    print("\n### Завдання 2: Система контролю доступу ###\n")
    task2.main()

    print("\n### Завдання 3: Хешування, CSV та JSON-логування ###\n")
    task3.main()


if __name__ == "__main__":
    main()
