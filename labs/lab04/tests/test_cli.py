"""Тести командного інтерфейсу: коди завершення, stdout і stderr."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main
from labs.lab04.tests.payloads import CVE_ID, empty_payload, make_payload

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"

EXPECTED_SAMPLE_REPORT = {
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


@pytest.fixture
def forbid_fetch(monkeypatch) -> Mock:
    """Підміняє клієнт двійником, який не можна викликати."""
    fake_fetch = Mock(side_effect=AssertionError("мережевий виклик"))
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    return fake_fetch


def write_json(tmp_path: Path, data) -> Path:
    path = tmp_path / "response.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_local_input_prints_only_json_report(capsys, forbid_fetch):
    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE)])
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out) == EXPECTED_SAMPLE_REPORT
    assert captured.err == ""
    forbid_fetch.assert_not_called()


def test_local_input_does_not_use_requests(capsys, monkeypatch):
    fake_get = Mock(side_effect=AssertionError("мережевий виклик"))
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    assert main.main(["--cve", CVE_ID, "--input", str(SAMPLE)]) == 0
    fake_get.assert_not_called()


def test_not_found_file_gives_code_0(capsys, tmp_path, forbid_fetch):
    path = write_json(tmp_path, empty_payload())
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["decision"] == "not_found"
    assert report["score"] is None


def test_invalid_json_file(capsys, tmp_path, forbid_fetch):
    path = tmp_path / "broken.json"
    path.write_text('{"vulnerabilities": [', encoding="utf-8")
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "некоректний JSON" in captured.err
    assert "Traceback" not in captured.err


def test_missing_file(capsys, tmp_path, forbid_fetch):
    path = tmp_path / "missing.json"
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "файл не знайдено" in captured.err


def test_invalid_structure_in_file(capsys, tmp_path, forbid_fetch):
    data = make_payload()
    data["vulnerabilities"].append(make_payload()["vulnerabilities"][0])
    path = write_json(tmp_path, data)
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "некоректна структура даних" in captured.err


@pytest.mark.parametrize(
    "cve",
    [
        "cve-2021-44228",
        "CVE-21-44228",
        "CVE-2021-442",
        "CVE-2021-44228x",
        " CVE-2021-44228",
        pytest.param("CVE-２０２１-44228", id="fullwidth-digits"),
    ],
)
def test_wrong_cve_argument_exits_2(capsys, forbid_fetch, cve):
    with pytest.raises(SystemExit) as exc_info:
        main.main(["--cve", cve])
    assert exc_info.value.code == 2
    assert "неправильний ідентифікатор CVE" in capsys.readouterr().err
    forbid_fetch.assert_not_called()


def test_missing_cve_argument_exits_2(capsys, forbid_fetch):
    with pytest.raises(SystemExit) as exc_info:
        main.main(["--input", str(SAMPLE)])
    assert exc_info.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "3", 3.0])
def test_wrong_variant_returns_2(capsys, monkeypatch, forbid_fetch, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    code = main.main(["--cve", CVE_ID, "--input", str(SAMPLE)])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "VARIANT_NUMBER" in captured.err


def test_other_variant_via_monkeypatch(capsys, monkeypatch, forbid_fetch):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 8)
    assert main.main(["--cve", CVE_ID, "--input", str(SAMPLE)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["variant"] == 8
    assert report["observed"] == "UNCHANGED"
    assert report["decision"] == "other"


def test_network_mode_uses_client(capsys, monkeypatch):
    fake_fetch = Mock(return_value=make_payload())
    monkeypatch.setattr(main.api_client, "fetch_response", fake_fetch)
    assert main.main(["--cve", CVE_ID]) == 0
    fake_fetch.assert_called_once_with("CVE-2099-10001")
    assert json.loads(capsys.readouterr().out) == EXPECTED_SAMPLE_REPORT


def make_http_error_get(status_code: int) -> Mock:
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.raise_for_status.side_effect = requests.HTTPError(
        f"{status_code} Server Error", response=response
    )
    return Mock(return_value=response)


def test_http_error_message_without_key(capsys, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "test-key-0000")
    monkeypatch.setattr(api_client.requests, "get", make_http_error_get(503))
    code = main.main(["--cve", CVE_ID])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "HTTP-помилку, статус 503" in captured.err
    assert "test-key-0000" not in captured.err


@pytest.mark.parametrize(
    ("exception", "message"),
    [
        (requests.exceptions.Timeout("t"), "час очікування"),
        (requests.exceptions.ConnectionError("c"), "з'єднатися"),
    ],
    ids=["timeout", "connection-error"],
)
def test_network_errors_return_1(capsys, monkeypatch, exception, message):
    monkeypatch.setattr(
        api_client.requests, "get", Mock(side_effect=exception)
    )
    code = main.main(["--cve", CVE_ID])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert message in captured.err


def test_invalid_json_from_network_returns_1(capsys, monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )
    assert main.main(["--cve", CVE_ID]) == 1
    assert "не є коректним JSON" in capsys.readouterr().err
