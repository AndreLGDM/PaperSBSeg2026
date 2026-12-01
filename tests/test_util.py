"""Unit tests for util.py (run with: python -m pytest)."""
import util

V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_compute_cvss_v31():
    assert util.compute_cvss(V31) == 9.8


def test_compute_severity_v31_critical():
    assert util.compute_severity_cvss(V31) == "CRITICAL"


def test_compute_severity_v2():
    assert util.compute_severity_cvss("AV:N/AC:L/Au:N/C:P/I:P/A:P") == "HIGH"


def test_compute_severity_missing_vector_is_unknown():
    assert util.compute_severity_cvss(None) == "UNKNOWN"
    assert util.compute_severity_cvss("") == "UNKNOWN"


def test_parse_github_fixing_commit_url():
    url = "https://github.com/element-hq/element-android/commit/53bd78b05de375c6e6b0b5aa794a56b4ba95984c"
    assert util.is_github_fixing_commit_url(url)
    assert util.parse_github_fixing_commit_url(url) == (
        "element-hq", "element-android", "53bd78b05de375c6e6b0b5aa794a56b4ba95984c")


def test_process_cve_with_nvd_v30_metric():
    nvd_cve = {
        "id": "CVE-0000-0001",
        "vulnStatus": "Analyzed",
        "metrics": {"cvssMetricV30": [{"cvssData": {
            "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]},
        "weaknesses": [{"description": [{"value": "CWE-200"}, {"value": "NVD-CWE-noinfo"}]}],
        "references": [{"url": "https://github.com/o/r/commit/abc123"}],
    }
    record = util.process_cve(nvd_cve, {"github_owner": "o", "github_repo": "r"})
    assert record["cvss_version"] == "3.0"
    assert record["cvss_score"] == 7.5
    assert record["cwe_list"] == ["CWE-200"]
    assert record["url_list"] == ["https://github.com/o/r/commit/abc123"]
