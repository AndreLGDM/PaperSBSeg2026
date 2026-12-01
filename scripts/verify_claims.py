"""Check that the committed datasets reproduce the numbers reported in the paper.

Usage (from the repository root):

    python scripts/verify_claims.py           # all claims
    python scripts/verify_claims.py 1         # only Claim #1 (RQ1)

Prints PASS/FAIL per check and exits with status 0 only if every check passes.
Runs offline in a few seconds; needs no credentials.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)  # datalayer uses paths relative to the repository root
sys.path.insert(0, ROOT)

import results  # noqa: E402

# Expected values, as reported in the paper (Section on RQ1, RQ2, RQ3).
EXPECTED = {
    1: [
        ("51 CVEs found", r"found 51 CVEs"),
        ("severity 8 LOW / 31 MEDIUM / 10 HIGH / 2 CRITICAL",
         r"8 LOW, 31 MEDIUM, 10 HIGH, 2 CRITICAL"),
        ("keycloak has 29 CVEs", r"keycloak \(29\)"),
        ("CVEs per project (Table 2): keycloak 29, matrix-rust-sdk 8, olm 5, "
         "element-android 4, matrix-ios-sdk 2, vodozemac 2, element-ios 1",
         r"keycloak \(29\), matrix-rust-sdk \(8\), olm \(5\), element-android \(4\), "
         r"matrix-ios-sdk \(2\), vodozemac \(2\), element-ios \(1\)"),
        ("CVSS from 1.3 to 9.8", r"from 1\.3 up to 9\.8"),
        ("mean 5.66, median 5.4, std 1.87",
         r"mean = 5\.66, median = 5\.4, and std = 1\.87"),
    ],
    2: [
        ("44 distinct CWEs", r"found 44 CWEs"),
        ("8 in CWE Top 25 (2025)", r"8 are listed in CWE TOP 25 \(2025\)"),
        ("10 in CWE Top 25 (2024)", r"10 are listed in CWE TOP 25 \(2024\)"),
        ("3 in CWE Top 10 KEV (2025)", r"3 are listed in CWE TOP 10 KEV \(2025\)"),
        ("3 in CWE Top 10 KEV (2024)", r"3 are listed in CWE\s+TOP 10 KEV \(2024\)"),
        ("CWE-287 Improper Authentication linked to 6 CVEs",
         r"Improper Authentication \(6\)"),
        ("CWEs in both lists: 2025 CWE-787, CWE-79, CWE-502; 2024 CWE-89, CWE-787, CWE-502",
         r"2025: CWE-787, CWE-79, CWE-502; and 2024: CWE-89, CWE-787, CWE-502"),
    ],
    3: [
        ("16 CVEs with fixing commits", r"found 16 fixed CVEs"),
        ("fixed CVEs per project: matrix-rust-sdk 6, element-android 3, keycloak 3, "
         "matrix-ios-sdk 2, vodozemac 2",
         r"matrix-rust-sdk \(6\), element-android \(3\), keycloak \(3\), "
         r"matrix-ios-sdk \(2\), vodozemac \(2\)"),
        ("std of changed files 12.95 and of changes 782.27",
         r"std = 12\.95\d.*std = 782\.27\d"),
        ("changed files 1..44, mean 6.700, median 2.000",
         r"files ranges from 1 up to 44, with mean = 6\.700, median = 2\.000"),
        ("changes 2..2595, mean 313.000, median 48.500",
         r"from 2\s+up to 2595, with mean = 313\.000, median = 48\.500"),
        ("additions mean 286.15, deletions mean 26.85 (Table 4)",
         r"Additions range from 1 up to 2396 \(median = 32\.00, mean = 286\.15\); "
         r"deletions range from 0 up to 199 \(median = 3\.50, mean = 26\.85\)"),
    ],
}
ANSWERS = {1: results.rq1_answer, 2: results.rq2_answer, 3: results.rq3_answer}


def check(claim):
    """Run the RQ of ``claim`` and test each expected value; return #failures."""
    text, table = ANSWERS[claim]()
    failures = 0
    print(f"== Claim #{claim} (RQ{claim})")
    for label, pattern in EXPECTED[claim]:
        ok = re.search(pattern, text, re.S) is not None
        failures += not ok
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}")
    if claim == 1:
        statuses = [line.split("|")[4].strip() for line in table.splitlines()
                    if line.startswith("| [CVE-")]
        counts = {k: statuses.count(k) for k in ("Deferred", "Modified", "Analyzed")}
        ok = counts == {"Deferred": 27, "Modified": 14, "Analyzed": 10}
        failures += not ok
        print(f"  [{'PASS' if ok else 'FAIL'}] NVD status 27 Deferred / 14 Modified / 10 Analyzed (found {counts})")
    if claim == 2:
        # Table 3: number of CVEs linked to each of the most frequent CWEs.
        counts = {}
        for line in table.splitlines():
            if line.startswith("| [CWE-"):
                cwe = line.split("]")[0][3:]
                counts[cwe] = line.split("|")[-2].count("CVE-")
        expected = {"CWE-287": 6, "CWE-322": 3, "CWE-290": 2, "CWE-200": 2,
                    "CWE-208": 2, "CWE-526": 2}
        found = {k: counts.get(k) for k in expected}
        ok = found == expected
        failures += not ok
        print(f"  [{'PASS' if ok else 'FAIL'}] Table 3 CVE counts per CWE {expected} (found {found})")
    if claim == 3:
        rows = sum(1 for line in table.splitlines()
                   if line.startswith("| ") and "/commit/" in line)
        ok = rows == 20
        failures += not ok
        print(f"  [{'PASS' if ok else 'FAIL'}] 20 fixing-commit entries (found {rows})")
    return failures


if __name__ == "__main__":
    claims = [int(a) for a in sys.argv[1:]] or [1, 2, 3]
    total = sum(check(c) for c in claims)
    print("ALL CLAIMS REPRODUCED" if total == 0 else f"{total} CHECK(S) FAILED")
    sys.exit(1 if total else 0)
