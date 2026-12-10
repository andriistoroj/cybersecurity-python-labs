"""Перевірка відповіді NVD і застосування правила варіанта."""

import math
from typing import Any

CVSS_FIELD_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset(
        {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}
    ),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

REJECTED_STATUS = "Rejected"


def _optional_text(container: dict[str, Any], key: str, where: str) -> Any:
    """Повертає None для відсутнього поля або непорожній рядок."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _english_description(cve: dict[str, Any]) -> str | None:
    """Повертає перший непорожній англійський опис або None."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("cve.descriptions має бути списком")
    selected = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("елементи cve.descriptions мають бути об'єктами")
        lang = item.get("lang")
        value = item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("lang і value в описі мають бути рядками")
        if selected is None and lang == "en" and value.strip():
            selected = value
    return selected


def _select_metric(metrics_v31: list[Any]) -> dict[str, Any]:
    """Повертає перший Primary-елемент або перший елемент списку."""
    for item in metrics_v31:
        if not isinstance(item, dict):
            raise ValueError("елементи cvssMetricV31 мають бути об'єктами")
    for item in metrics_v31:
        if item.get("type") == "Primary":
            return item
    return metrics_v31[0]


def _valid_score(value: Any) -> float | int:
    """Перевіряє, що baseScore є скінченним числом від 0 до 10."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("baseScore має бути числом")
    if not math.isfinite(value) or not 0 <= value <= 10:
        raise ValueError("baseScore має бути скінченним числом від 0 до 10")
    return value


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None.

    None означає порожній результат пошуку. Запис — новий словник:
    cve_id, vuln_status, description (str | None);
    score (число | None), score_source, cvss_version, vector (str | None);
    cvss_data (копія cvssData вибраної оцінки | None).
    Для статусу Rejected або відсутнього статусу оцінки не аналізуються.
    За порушення контракту піднімається ValueError; payload не змінюється.
    """
    if not isinstance(payload, dict):
        raise ValueError("відповідь має бути JSON-об'єктом")
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("vulnerabilities має бути списком")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("vulnerabilities містить більше одного запису")
    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("елемент vulnerabilities має містити об'єкт cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    record: dict[str, Any] = {
        "cve_id": cve_id,
        "vuln_status": _optional_text(cve, "vulnStatus", "cve"),
        "description": _english_description(cve),
        "score": None,
        "score_source": None,
        "cvss_version": None,
        "vector": None,
        "cvss_data": None,
    }
    status = record["vuln_status"]
    if status is None or status == REJECTED_STATUS:
        return record

    if "metrics" not in cve:
        return record
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("cve.metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return record
    metrics_v31 = metrics["cvssMetricV31"]
    if not isinstance(metrics_v31, list):
        raise ValueError("metrics.cvssMetricV31 має бути списком")
    if not metrics_v31:
        return record

    metric = _select_metric(metrics_v31)
    cvss_data = metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("cvssData має бути об'єктом")
    if "baseScore" not in cvss_data:
        raise ValueError("cvssData.baseScore відсутній")
    version = _optional_text(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise ValueError('cvssData.version має дорівнювати "3.1"')

    record["score"] = _valid_score(cvss_data["baseScore"])
    record["score_source"] = _optional_text(metric, "source", "cvssMetricV31")
    record["cvss_version"] = version
    record["vector"] = _optional_text(cvss_data, "vectorString", "cvssData")
    record["cvss_data"] = dict(cvss_data)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта і повертає словник JSON-звіту.

    Стани decision: not_found, rejected, insufficient_data, review, other.
    За неправильного варіанта чи значення поля піднімається ValueError.
    """
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("номер варіанта має бути цілим числом від 1 до 15")
    threshold, field, expected = VARIANT_RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": threshold,
            "field": field,
            "expected": expected,
        },
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["vuln_status"]
    if record["vuln_status"] == REJECTED_STATUS:
        report["decision"] = "rejected"
        return report
    report["decision"] = "insufficient_data"
    if record["vuln_status"] is None or record["cvss_data"] is None:
        return report

    report["cvss_version"] = record["cvss_version"]
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = record["vector"]
    cvss_data = record["cvss_data"]
    if field not in cvss_data:
        return report
    observed = cvss_data[field]
    if (
        not isinstance(observed, str)
        or observed not in CVSS_FIELD_VALUES[field]
    ):
        raise ValueError(f"cvssData.{field} має недопустиме значення")

    report["observed"] = observed
    if record["score"] >= threshold and observed == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
