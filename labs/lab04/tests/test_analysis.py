import copy

import pytest

from labs.lab04 import analysis


def cve_of(payload):
    return payload["vulnerabilities"][0]["cve"]


def metric_of(payload, index=0):
    return cve_of(payload)["metrics"]["cvssMetricV31"][index]


def record_for(payload, cve_id="CVE-2099-10001"):
    return analysis.extract_record(payload, cve_id)


# ---- ТЕСТ НА МЕЖІ ПОРОГА (варіант 10: T=6.0, privilegesRequired == LOW) ----
@pytest.mark.parametrize(
    ("score", "pr", "expected"),
    [
        (5.9, "LOW", "other"),    # нижче порога
        (6.0, "LOW", "review"),   # рівно на порозі
        (6.1, "LOW", "review"),   # вище порога
        (9.8, "NONE", "other"),   # висока оцінка, ознаки немає
        (9.8, "HIGH", "other"),
        (6.0, "NONE", "other"),
    ],
)
def test_variant_10_decision(make_payload, cve_id, score, pr, expected):
    payload = make_payload(score=score, privilegesRequired=pr)
    report = analysis.build_report(record_for(payload), cve_id, 10)
    assert report["decision"] == expected
    assert report["observed"] == pr


def test_sample_gives_other_for_variant_10(sample_payload, cve_id):
    report = analysis.build_report(record_for(sample_payload), cve_id, 10)
    assert report["decision"] == "other"
    assert report["observed"] == "NONE"
    assert report["rule"] == {
        "threshold": 6.0, "field": "privilegesRequired", "expected": "LOW",
    }


# ---- стани ----
def test_not_found(cve_id):
    assert analysis.extract_record({"vulnerabilities": []}, cve_id) is None
    report = analysis.build_report(None, cve_id, 10)
    assert report["decision"] == "not_found"
    assert report["score"] is None and report["observed"] is None
    assert report["cve_id"] == cve_id and report["variant"] == 10


def test_rejected_even_with_high_score(make_payload, cve_id):
    payload = make_payload(status="Rejected", score=10, privilegesRequired="LOW")
    report = analysis.build_report(record_for(payload), cve_id, 10)
    assert report["decision"] == "rejected"
    assert report["score"] is None and report["observed"] is None
    assert report["vuln_status"] == "Rejected"


def test_missing_status_is_insufficient(make_payload, cve_id):
    report = analysis.build_report(record_for(make_payload(status=None)), cve_id, 10)
    assert report["decision"] == "insufficient_data"


def test_missing_score_is_insufficient(make_payload, cve_id):
    payload = make_payload()
    cve_of(payload)["metrics"]["cvssMetricV31"] = []
    report = analysis.build_report(record_for(payload), cve_id, 10)
    assert report["decision"] == "insufficient_data"


def test_missing_field_is_insufficient(make_payload, cve_id):
    payload = make_payload()
    del metric_of(payload)["cvssData"]["privilegesRequired"]
    report = analysis.build_report(record_for(payload), cve_id, 10)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8


@pytest.mark.parametrize("value", [None, "MAYBE", "low", 5])
def test_invalid_field_value_is_error(make_payload, cve_id, value):
    payload = make_payload()
    metric_of(payload)["cvssData"]["privilegesRequired"] = value
    with pytest.raises(ValueError):
        analysis.build_report(record_for(payload), cve_id, 10)


# ---- вибір оцінки ----
def test_primary_beats_previous_secondary(make_payload, cve_id):
    payload = make_payload()
    primary = metric_of(payload)
    secondary = copy.deepcopy(primary)
    secondary["type"] = "Secondary"
    secondary["source"] = "other@example.invalid"
    secondary["cvssData"]["baseScore"] = 5.0
    cve_of(payload)["metrics"]["cvssMetricV31"] = [secondary, primary]
    record = record_for(payload)
    assert record["cvss"]["score"] == 9.8
    assert record["cvss"]["source"] == "nvd@nist.gov"


def test_first_item_without_primary(make_payload, cve_id):
    payload = make_payload()
    first = metric_of(payload)
    first["type"] = "Secondary"
    first["cvssData"]["baseScore"] = 4.0
    second = copy.deepcopy(first)
    second["cvssData"]["baseScore"] = 8.0
    cve_of(payload)["metrics"]["cvssMetricV31"] = [first, second]
    assert record_for(payload)["cvss"]["score"] == 4.0


# ---- помилки даних ----
@pytest.mark.parametrize(
    "score", ["9.8", True, None, float("nan"), float("inf"), -0.1, 10.1]
)
def test_bad_score_is_error(make_payload, cve_id, score):
    payload = make_payload()
    metric_of(payload)["cvssData"]["baseScore"] = score
    with pytest.raises(ValueError):
        record_for(payload)


@pytest.mark.parametrize("payload", [[], "x", None, {}, {"vulnerabilities": None}])
def test_bad_payload_is_error(payload, cve_id):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, cve_id)


def test_id_mismatch_is_error(sample_payload):
    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, "CVE-2099-10002")


@pytest.mark.parametrize("variant", [0, 16, True, "10", 10.0, None])
def test_invalid_variant_is_error(sample_payload, cve_id, variant):
    with pytest.raises(ValueError):
        analysis.build_report(record_for(sample_payload), cve_id, variant)


def test_functions_do_not_change_payload(sample_payload, cve_id):
    original = copy.deepcopy(sample_payload)
    analysis.build_report(record_for(sample_payload), cve_id, 10)
    assert sample_payload == original