"""Точка входу ЛР №2: команди ``demo`` та ``analyze``."""

from __future__ import annotations

import argparse
import sys

from labs.lab02 import task1, task2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description=(
            "ООП-модель користувача та аудитор правил фаєрвола (варіант 3)"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("demo", help="демонстрація Завдання 1 (ООП)")

    analyze = subparsers.add_parser(
        "analyze", help="аудит правил фаєрвола (Завдання 2)"
    )
    task2.add_arguments(analyze)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        task1.run_demo()
        return 0
    return task2.run_analysis(args)


if __name__ == "__main__":
    sys.exit(main())
