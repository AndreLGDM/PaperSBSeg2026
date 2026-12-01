# Snapshot metadata

The JSON files in this directory are the frozen snapshot used in the paper.

| Item | Value |
|---|---|
| Added to the repository | 2026-05-25 14:25 (UTC-3), commit `23b7c7a` |
| Sources | NVD CVE API 2.0; GitHub REST API (security advisories, commits) |
| Input | `input/target.json` (7 upstream projects) |
| CWE reference data | CWE List 4.20; CWE Top 25 and Top 10 KEV, 2024 and 2025 |
| Records | 51 CVEs (`CVEs_DT.json`), 16 CVEs with fixing commits / 20 entries (`CVE_Fixes.json`) |
| Most recent CVE in the snapshot | CVE-2025-66622 |

The exact collection timestamp was not logged by the original run; the
collection happened on or before the commit date above. New collections should
use `python pipeline.py --output-dir output-new` so this snapshot is preserved,
and record their date here or next to the new files.
