"""Тести перевірки відповіді NVD і правила варіанта 3."""

import copy
import math
from typing import Any

import pytest

from labs.lab04.analysis import build_report, extract_record
from labs.lab04.tests.payloads import (
    CVE_ID,
    DESCRIPTION,
    VECTOR,
    cve_of,
    empty_payload,
    make_metric,
    make_payload,
)

VARIANT = 3
RULE = {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"}


def analyze(payload: Any, variant: int = VARIANT) -> dict[str, Any]:
    """Повний ланцюжок аналізу для одного варіанта."""
    return build_report(extract_record(payload, CVE_ID), CVE_ID, variant)


@pytest.fixture
def payload() -> dict[str, Any]:
    return make_payload()


@pytest.mark.parametrize(
    ("score", "expected_decision"),
    [
        (6.9, "other"),
        (7.0, "review"),
        (7.1, "review"),
    ],
)
def test_decision_by_score_threshold(score, expected_decision):
    report = analyze(make_payload([make_metric(score=score)]))
    assert report["score"] == score
    assert report["observed"] == "NONE"
    assert report["decision"] == expected_decision


@pytest.mark.parametrize("privileges", ["LOW", "HIGH"])
def test_high_score_with_other_privileges_is_other(privileges):
    report = analyze(make_payload([make_metric(9.8, privileges)]))
    assert report["observed"] == privileges
    assert report["decision"] == "other"


def test_full_report_for_review(payload):
    assert analyze(payload) == {
        "cve_id": "CVE-2099-10001",
        "variant": 3,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 7.0,
            "field": "privilegesRequired",
            "expected": "NONE",
        },
        "observed": "NONE",
        "decision": "review",
    }


def test_not_found_keeps_only_request_fields():
    assert extract_record(empty_payload(), CVE_ID) is None
    assert analyze(empty_payload()) == {
        "cve_id": "CVE-2099-10001",
        "variant": 3,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": 7.0,
            "field": "privilegesRequired",
            "expected": "NONE",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score():
    report = analyze(make_payload([make_metric(10.0)], status="Rejected"))
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == DESCRIPTION
    assert report["score"] is None
    assert report["score_source"] is None
    assert report["vector"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient_data(payload):
    del cve_of(payload)["vulnStatus"]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == DESCRIPTION
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_metrics_is_insufficient_data(payload):
    del cve_of(payload)["metrics"]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None


def test_missing_cvss_v31_key_is_insufficient_data(payload):
    cve_of(payload)["metrics"] = {"cvssMetricV2": [{"source": "x"}]}
    assert analyze(payload)["decision"] == "insufficient_data"


def test_empty_cvss_v31_is_insufficient_data():
    report = analyze(make_payload([]))
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient_data(payload):
    del cve_of(payload)["metrics"]["cvssMetricV31"][0]["cvssData"][
        "privilegesRequired"
    ]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["vector"] == VECTOR
    assert report["observed"] is None


@pytest.mark.parametrize("privileges", [None, "none", "ADMIN", "", 0])
def test_invalid_variant_field_raises(privileges):
    with pytest.raises(ValueError):
        analyze(make_payload([make_metric(9.8, privileges)]))


@pytest.mark.parametrize(
    "score",
    ["9.8", True, False, None, math.nan, math.inf, -math.inf, -0.1, 10.1],
)
def test_invalid_base_score_raises(score):
    with pytest.raises(ValueError):
        analyze(make_payload([make_metric(score=score)]))


def test_score_bounds_are_accepted():
    assert analyze(make_payload([make_metric(0)]))["decision"] == "other"
    assert analyze(make_payload([make_metric(10)]))["decision"] == "review"


def test_metrics_null_raises(payload):
    cve_of(payload)["metrics"] = None
    with pytest.raises(ValueError):
        analyze(payload)


def test_cvss_v31_null_raises(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"] = None
    with pytest.raises(ValueError):
        analyze(payload)


def test_metric_item_not_object_raises():
    with pytest.raises(ValueError):
        analyze(make_payload([make_metric(), "Primary"]))


def test_cvss_data_missing_raises(payload):
    del cve_of(payload)["metrics"]["cvssMetricV31"][0]["cvssData"]
    with pytest.raises(ValueError):
        analyze(payload)


def test_wrong_cvss_version_raises(payload):
    cve_of(payload)["metrics"]["cvssMetricV31"][0]["cvssData"]["version"] = (
        "3.0"
    )
    with pytest.raises(ValueError):
        analyze(payload)


def test_empty_source_raises():
    with pytest.raises(ValueError):
        analyze(make_payload([make_metric(source="")]))


def test_mismatched_cve_id_raises(payload):
    cve_of(payload)["id"] = "CVE-2099-10002"
    with pytest.raises(ValueError):
        analyze(payload)


def test_two_vulnerabilities_raise(payload):
    payload["vulnerabilities"].append(
        copy.deepcopy(payload["vulnerabilities"][0])
    )
    with pytest.raises(ValueError):
        analyze(payload)


@pytest.mark.parametrize(
    "bad_payload",
    [[], None, {"totalResults": 0}, {"vulnerabilities": None}],
    ids=["list", "null", "no-vulnerabilities", "vulnerabilities-null"],
)
def test_invalid_wrapper_raises(bad_payload):
    with pytest.raises(ValueError):
        extract_record(bad_payload, CVE_ID)


def test_empty_status_raises(payload):
    cve_of(payload)["vulnStatus"] = ""
    with pytest.raises(ValueError):
        analyze(payload)


def test_primary_after_secondary_has_priority():
    metrics = [
        make_metric(9.9, "LOW", "Secondary", "secondary@example.org"),
        make_metric(7.5, "NONE", "Primary", "nvd@nist.gov"),
    ]
    report = analyze(make_payload(metrics))
    assert report["score"] == 7.5
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "NONE"
    assert report["decision"] == "review"


def test_first_metric_without_primary():
    metrics = [
        make_metric(6.0, "NONE", "Secondary", "first@example.org"),
        make_metric(9.8, "NONE", "Secondary", "second@example.org"),
    ]
    report = analyze(make_payload(metrics))
    assert report["score"] == 6.0
    assert report["score_source"] == "first@example.org"
    assert report["decision"] == "other"


def test_first_english_non_empty_description(payload):
    cve_of(payload)["descriptions"] = [
        {"lang": "es", "value": "Descripción."},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "Second English text."},
    ]
    assert analyze(payload)["description"] == "Second English text."


def test_no_english_description_is_null(payload):
    cve_of(payload)["descriptions"] = [{"lang": "es", "value": "Texto."}]
    assert analyze(payload)["description"] is None


def test_payload_is_not_modified(payload):
    original = copy.deepcopy(payload)
    record = extract_record(payload, CVE_ID)
    build_report(record, CVE_ID, VARIANT)
    assert payload == original


@pytest.mark.parametrize("variant", [0, 16, True, 3.0, "3"])
def test_invalid_variant_raises(variant):
    with pytest.raises(ValueError):
        build_report(None, CVE_ID, variant)


def test_variant_1_rule_for_sample(payload):
    report = analyze(payload, variant=1)
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "attackVector",
        "expected": "NETWORK",
    }
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "review"
