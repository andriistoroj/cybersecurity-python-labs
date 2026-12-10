# ЛР №4 — Інтеграція з NVD CVE API та автоматизоване тестування

Консольна утиліта шукає запис CVE у National Vulnerability Database
(NVD CVE API 2.0) або читає локальну відповідь NVD, перевіряє структуру
даних, застосовує правило варіанта та друкує JSON-звіт.

## Варіант і правило

Варіант **3** (`shared/student.py`, `VARIANT_NUMBER = 3`):

```
score >= 7.0  і  cvssData.privilegesRequired == "NONE"
```

`privilegesRequired` — метрика CVSS v3.1, що описує рівень привілеїв,
потрібних атакувальнику до атаки (`NONE`, `LOW`, `HIGH`). `NONE` означає,
що для експлуатації не потрібні попередні привілеї. Оцінка й ознака
беруться з однієї вибраної оцінки CVSS v3.1 (перша `Primary`, інакше
перша в списку `metrics.cvssMetricV31`).

## Встановлення

Усі команди виконуються з кореня репозиторію:

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1          # Windows PowerShell
# source .venv/Scripts/activate     # Git Bash
python -m pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі, синтетичний запис `CVE-2099-10001`):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Мережевий режим (один ручний запит до NVD):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ NVD необов'язковий. Якщо змінна середовища `NVD_API_KEY` містить
непорожнє значення, воно передається в HTTP-заголовку `apiKey`
(не в URL). Ключ не зберігайте у файлах проєкту.

Коди завершення: `0` — звіт сформовано (зокрема `not_found`,
`insufficient_data`); `1` — помилка отримання, читання чи перевірки даних;
`2` — неправильні аргументи або номер варіанта. Помилки виводяться
у stderr без трасування стека.

## Формат звіту

```json
{
  "cve_id": "CVE-2099-10001",
  "variant": 3,
  "description": "Synthetic vulnerability for offline API testing.",
  "vuln_status": "Analyzed",
  "cvss_version": "3.1",
  "score": 9.8,
  "score_source": "nvd@nist.gov",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "rule": {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
  "observed": "NONE",
  "decision": "review"
}
```

Стани `decision` (у порядку перевірки): `not_found` → `rejected` →
`insufficient_data` → `review` → `other`. Відсутні значення — `null`.

## Структура

- `api_client.py` — `build_headers()`, `fetch_response(cve_id)`: один GET
  з `timeout=(3.05, 10)` та `allow_redirects=False`.
- `analysis.py` — `extract_record(payload, cve_id)`,
  `build_report(record, cve_id, variant)`: перевірка даних і правило.
- `main.py` — `load_response(path)`, `main(argv=None)`: аргументи CLI,
  повідомлення про помилки, коди завершення.
- `data/nvd_sample.json` — синтетична відповідь NVD.
- `tests/` — тести аналізу, клієнта та CLI (без реальної мережі).

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
python -m pytest labs/lab04/tests -v
ruff check labs/lab04
ruff format --check labs/lab04
```

`tests/conftest.py` перед кожним тестом видаляє `NVD_API_KEY` і забороняє
справжні запити Requests.
