"""Helpers to process CVE, CVSS, CWE and GitHub commit data.
"""
from cvss import CVSS2, CVSS3, CVSS4
from urllib.parse import urlparse
import re

def get_cves_ids(cves):
    """Return the unique CVE IDs contained in an NVD API ``vulnerabilities`` list."""
    cve_ids = []
    for cve in cves:
        cve_id = cve.get("cve", {}).get("id")
        if cve_id is not None:
            cve_ids.append(cve_id)
    return list(set(cve_ids))

def _compute_severity_cvss2(vector: str) -> str:
    """
    Return the overall CVSS v2 severity.
    """
    return CVSS2(vector).severities()[0].upper()


def _compute_severity_cvss30(vector: str) -> str:
    """
    Return the overall CVSS v3.0 severity.
    """
    return CVSS3(vector).severities()[0].upper()


def _compute_severity_cvss31(vector: str) -> str:
    """
    Return the overall CVSS v3.1 severity.
    """
    return CVSS3(vector).severities()[0].upper()


def _compute_severity_cvss40(vector: str) -> str:
    """
    Return the overall CVSS v4.0 severity.
    """
    return CVSS4(vector).severities()[0].upper()


def compute_severity_cvss(vector: str) -> str:
    """
    Auto-detect the CVSS version and return 
    the overall CVSS severity ("UNKNOWN" if the CVE has no CVSS vector).
    """
    if not vector:
        return "UNKNOWN"
    vector = vector.strip()

    if vector.startswith("CVSS:4.0/"):
        return _compute_severity_cvss40(vector)

    if vector.startswith("CVSS:3.0/"):
        return _compute_severity_cvss30(vector)

    if vector.startswith("CVSS:3.1/"):
        return _compute_severity_cvss31(vector)

    # CVSS v2 usually has no CVSS:x.x prefix.
    return _compute_severity_cvss2(vector)

def _compute_cvss2(vector: str) -> float:
    """
    Return the overall CVSS v2 score.
    """
    return float(CVSS2(vector).scores()[0])


def _compute_cvss30(vector: str) -> float:
    """
    Return the overall CVSS v3.0 score.
    """
    return float(CVSS3(vector).scores()[0])


def _compute_cvss31(vector: str) -> float:
    """
    Return the overall CVSS v3.1 score.
    """
    return float(CVSS3(vector).scores()[0])


def _compute_cvss40(vector: str) -> float:
    """
    Return the overall CVSS v4.0 score.
    """
    return float(CVSS4(vector).scores()[0])


def compute_cvss(vector: str) -> float:
    """
    Auto-detect the CVSS version and return 
    the overall CVSS score.
    """
    vector = vector.strip()

    if vector.startswith("CVSS:4.0/"):
        return _compute_cvss40(vector)

    if vector.startswith("CVSS:3.0/"):
        return _compute_cvss30(vector)

    if vector.startswith("CVSS:3.1/"):
        return _compute_cvss31(vector)

    # CVSS v2 usually has no CVSS:x.x prefix.
    return _compute_cvss2(vector)

def is_fixing_commit_url(url:str=None):
    commit_pattern = r'[0-9a-fA-F]{40}$'
    return re.search(commit_pattern, url) is not None

def extract_fixing_commit_sha(url:str=None):
    commit_pattern = r'[0-9a-fA-F]{40}$'
    match = re.search(commit_pattern, url)
    return match.group(0) if match else None

def is_github_fixing_commit_url(url:str=None):
    commit_pattern = r'https://github\.com/[^/]+/[^/]+/commit/[0-9a-fA-F]{40}$'
    return re.search(commit_pattern, url) is not None

def parse_github_fixing_commit_url(url:str=None):
    """
    Expects URLs like:
      https://github.com/<owner>/<repo>/commit/<sha>
    Returns (owner, repo, sha)
    """
    u = urlparse(url)
    if u.netloc not in {"github.com", "www.github.com"}:
        raise ValueError("Only github.com URLs are supported in this script.")
    matching = re.match(r"^/([^/]+)/([^/]+)/commit/([0-9a-fA-F]{7,40})/?$", u.path)
    if not matching:
        raise ValueError("Not a valid GitHub commit URL.")
    owner, repo, sha = matching.group(1), matching.group(2), matching.group(3)
    return owner, repo, sha

def _retrieve_primary_score(version, record):
    version_map = {"cvssMetricV2": "2.0", 
                   "cvssMetricV3": "3.0", 
                   "cvssMetricV30": "3.0", 
                   "cvssMetricV31": "3.1", 
                   "cvssMetricV40": "4.0"}
    cvss_version = None
    cvss_score = None
    cvss_vector = None

    metric = record.get(version)
    if metric is not None:
        cvss_version = version_map.get(version)
        cvss_score = compute_cvss(metric[0].get("cvssData").get("vectorString"))
        cvss_vector = metric[0].get("cvssData").get("vectorString")

    return cvss_version, cvss_score, cvss_vector        


def process_cve(cve, extra):
    cve_record = {}
    cve_record["github_owner"] = extra.get("github_owner")
    cve_record["github_repo"] = extra.get("github_repo")
    cve_record["cve_id"] = cve.get("id")
    cve_record["cve_status"] = cve.get("vulnStatus")

    cvss_version = None
    cvss_score = None
    cvss_vector = None

    if cve.get("metrics"):
        metrics = cve.get("metrics")
        if metrics.get("cvssMetricV2"):
            cvss_version, cvss_score, cvss_vector = _retrieve_primary_score("cvssMetricV2", metrics)
        
        if metrics.get("cvssMetricV3"):
            cvss_version, cvss_score, cvss_vector = _retrieve_primary_score("cvssMetricV3", metrics)

        # The NVD CVE API 2.0 names CVSS v3.0 metrics "cvssMetricV30".
        if metrics.get("cvssMetricV30"):
            cvss_version, cvss_score, cvss_vector = _retrieve_primary_score("cvssMetricV30", metrics)
        
        
        if metrics.get("cvssMetricV31"):
            cvss_version, cvss_score, cvss_vector = _retrieve_primary_score("cvssMetricV31", metrics)
        
        if metrics.get("cvssMetricV40"):
            cvss_version, cvss_score, cvss_vector = _retrieve_primary_score("cvssMetricV40", metrics)
    
    cve_record["cvss_version"] = cvss_version
    cve_record["cvss_score"] = cvss_score
    cve_record["cvss_vector"] = cvss_vector
    
    cve_record["cwe_list"] = []
    if len(cve.get("weaknesses")) > 0:
        for weakness in cve.get("weaknesses"):
            for description in weakness.get("description"):
                if re.match(r'CWE-\d{1,7}', description.get("value")) is not None:
                    cve_record["cwe_list"].append(description.get("value"))
        cve_record["cwe_list"] = list(set(cve_record["cwe_list"]))

    cve_record["url_list"] = []
    if len(cve.get("references")) > 0:
        for reference in cve.get("references"):
            cve_record["url_list"].append(reference.get("url"))
        cve_record["url_list"] = list(set(cve_record["url_list"]))
    
    return cve_record