# ЛР №2 — Варіант 3: Валідатор та аналізатор правил фаєрвола

## Встановлення
```bash
python -m venv .venv
.venv\Scripts\activate          # Windows (Linux/macOS: source .venv/bin/activate)
pip install -r requirements.txt
```

## Вхідні файли
`labs/lab02/data/data_v03/firewall_rules.json` — список правил з полями
`id`, `source`, `destination`, `port`, `action`. Також підтримується CSV з такими ж колонками.

## Запуск
```bash
python -m labs.lab02.main demo
python -m labs.lab02.main analyze --rules-file labs/lab02/data/data_v03/firewall_rules.json \
    --output labs/lab02/data/data_v03/fw_audit_report.json --check-conflicts --log-level INFO
```

## Параметри `analyze`
| Параметр | Опис |
|---|---|
| `--rules-file` | (обов'язковий) шлях до JSON/CSV з правилами |
| `--output` | JSON-звіт аудиту (типово `fw_audit_report.json` поряд із файлом правил) |
| `--cleaned-output` | JSON з очищеним списком (типово `<output>_cleaned.json`) |
| `--check-conflicts` | прапорець: шукати суперечливі правила ALLOW/DENY |
| `--log-level` | DEBUG / INFO / WARNING / ERROR / CRITICAL |
| `--log-file` | додатково писати журнал аудиту у файл |

## Що перевіряється
- Синтаксис IPv4/CIDR, порту (1–65535 або ANY) і дії (ALLOW/DENY) через `re`.
- Дублікати та конфлікти через `collections.defaultdict` (ключ: source, destination, port).
- Небезпечні ALLOW-правила: порт `ANY` або джерело `0.0.0.0/0`.
- Очищений список = коректні правила без дублікатів.

## Поведінка при помилках
Відсутній файл, некоректний JSON/CSV або недоступний шлях запису — повідомлення `[ERROR]`
і код завершення 2 (без traceback). Некоректні правила не зупиняють роботу: вони потрапляють у звіт.
