import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

EXPECTED_REPORT = {
    "cve_id": "CVE-2099-10001",
    "variant": 10,
    "description": "Synthetic vulnerability for offline API testing.",
    "vuln_status": "Analyzed",
    "cvss_version": "3.1",
    "score": 9.8,
    "score_source": "nvd@nist.gov",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "rule": {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    "observed": "NONE",
    "decision": "other",
}


@pytest.fixture(autouse=True)
def variant_10(monkeypatch):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 10)


def run(capsys, *argv):
    code = main.main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_local_mode_without_network(capsys, monkeypatch, local_file):
    fake = Mock(side_effect=AssertionError("мережа в локальному режимі"))
    monkeypatch.setattr(api_client, "fetch_response", fake)
    code, out, err = run(capsys, "--cve", "CVE-2099-10001", "--input", str(local_file))
    assert code == 0 and err == ""
    assert json.loads(out) == EXPECTED_REPORT
    fake.assert_not_called()


def test_network_mode_uses_client(capsys, monkeypatch, sample_payload):
    fake = Mock(return_value=sample_payload)
    monkeypatch.setattr(api_client, "fetch_response", fake)
    code, out, _ = run(capsys, "--cve", "CVE-2099-10001")
    assert code == 0
    assert json.loads(out) == EXPECTED_REPORT
    fake.assert_called_once_with("CVE-2099-10001")


def test_missing_file(capsys, tmp_path):
    code, out, err = run(
        capsys, "--cve", "CVE-2099-10001", "--input", str(tmp_path / "none.json")
    )
    assert (code, out) == (1, "")
    assert "не знайдено" in err and "Traceback" not in err


def test_invalid_json_file(capsys, tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    code, out, err = run(capsys, "--cve", "CVE-2099-10001", "--input", str(path))
    assert (code, out) == (1, "")
    assert "JSON" in err


def test_data_error_exits_with_one(capsys, tmp_path):
    path = tmp_path / "wrong.json"
    path.write_text('{"vulnerabilities": "nope"}', encoding="utf-8")
    code, out, err = run(capsys, "--cve", "CVE-2099-10001", "--input", str(path))
    assert (code, out) == (1, "")
    assert "Помилка перевірки даних" in err


@pytest.mark.parametrize(
    "bad_id", ["cve-2099-10001", "CVE-2099-123", "CVE-2099-10001 ", ""]
)
def test_invalid_cve_exits_with_two(capsys, bad_id):
    with pytest.raises(SystemExit) as info:
        main.main(["--cve", bad_id])
    assert info.value.code == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("bad_variant", [0, 16, True, "10", None])
def test_invalid_variant_exits_with_two(capsys, monkeypatch, local_file, bad_variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", bad_variant)
    code, out, err = run(capsys, "--cve", "CVE-2099-10001", "--input", str(local_file))
    assert (code, out) == (2, "")
    assert "VARIANT_NUMBER" in err


def http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.HTTPError(response=response)


@pytest.mark.parametrize(
    ("error", "fragment"),
    [
        (requests.exceptions.ConnectTimeout("t"), "очікування"),
        (requests.exceptions.ConnectionError("c"), "з'єднання"),
        (http_error(404), "404"),
        (api_client.UnexpectedStatusError(302), "302"),
        (requests.exceptions.JSONDecodeError("Invalid JSON", "{", 1), "JSON"),
    ],
)
def test_network_errors_exit_with_one(capsys, monkeypatch, error, fragment):
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=error))
    code, out, err = run(capsys, "--cve", "CVE-2099-10001")
    assert (code, out) == (1, "")
    assert fragment in err and "Traceback" not in err


def test_secret_and_error_text_not_printed(capsys, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "super-secret-key")
    error = requests.exceptions.ConnectionError("apiKey=super-secret-key body")
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=error))
    code, out, err = run(capsys, "--cve", "CVE-2099-10001")
    assert code == 1
    assert "super-secret-key" not in out + err