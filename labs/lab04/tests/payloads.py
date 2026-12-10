"""Фабрики синтетичних відповідей NVD для тестів (щоразу нові словники)."""

from typing import Any

CVE_ID = "CVE-2099-10001"
DESCRIPTION = "Synthetic vulnerability for offline API testing."
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def make_metric(
    score: Any = 9.8,
    privileges: Any = "NONE",
    metric_type: str = "Primary",
    source: str = "nvd@nist.gov",
) -> dict[str, Any]:
    """Повертає новий елемент cvssMetricV31."""
    return {
        "source": source,
        "type": metric_type,
        "cvssData": {
            "version": "3.1",
            "vectorString": VECTOR,
            "baseScore": score,
            "baseSeverity": "CRITICAL",
            "attackVector": "NETWORK",
            "attackComplexity": "LOW",
            "privilegesRequired": privileges,
            "userInteraction": "NONE",
            "scope": "UNCHANGED",
            "confidentialityImpact": "HIGH",
            "integrityImpact": "HIGH",
            "availabilityImpact": "HIGH",
        },
        "exploitabilityScore": 3.9,
        "impactScore": 5.9,
    }


def make_payload(
    metrics: list[dict[str, Any]] | None = None,
    status: str = "Analyzed",
) -> dict[str, Any]:
    """Повертає нову відповідь NVD з одним записом CVE-2099-10001."""
    if metrics is None:
        metrics = [make_metric()]
    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "format": "NVD_CVE",
        "version": "2.0",
        "vulnerabilities": [
            {
                "cve": {
                    "id": CVE_ID,
                    "vulnStatus": status,
                    "descriptions": [
                        {"lang": "en", "value": DESCRIPTION},
                        {"lang": "es", "value": "Vulnerabilidad sintética."},
                    ],
                    "metrics": {"cvssMetricV31": metrics},
                }
            }
        ],
    }


def empty_payload() -> dict[str, Any]:
    """Повертає відповідь з порожнім результатом пошуку."""
    return {
        "resultsPerPage": 0,
        "startIndex": 0,
        "totalResults": 0,
        "vulnerabilities": [],
    }


def cve_of(payload: dict[str, Any]) -> dict[str, Any]:
    """Повертає об'єкт cve єдиного запису відповіді."""
    return payload["vulnerabilities"][0]["cve"]
