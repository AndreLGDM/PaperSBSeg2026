# Título do projeto: Supporting Upstream Vulnerability Triage in Fork-Based Development

Evaluated version: the latest version published in the CTA (v1.2-sbseg2026,
on branch `main`); earlier versions are tagged `v1.0-sbseg2026` and
`v1.1-sbseg2026`.

Replication package for the paper *Supporting Upstream Vulnerability Triage in
Fork-Based Development: A Brazilian Government Experience*.

## Resumo do artigo (Paper Abstract)

The paper reports a Brazilian government experience with monitoring upstream
vulnerabilities in a secure mobile communication application derived from the
Matrix/Element ecosystem. The artifact implements an automated workflow that
combines CPE-based queries to the National Vulnerability Database (NVD), mining
of the GitHub Advisory Database, CWE enrichment, and extraction of metadata from
vulnerability-fixing commits. The resulting evidence supports human AppSec
triage, remediation planning, patch inspection, and documented downstream
security assessment in fork-based development.

The artifact contains the collection pipeline, the input configuration, the
datasets used in the paper, and the analysis code needed to reproduce the main
results for RQ1, RQ2, and RQ3.

# Estrutura do readme.md (README Structure)

This README first identifies the requested artifact badges and execution
environment. It then documents dependencies, security considerations,
installation, a minimum test, and the experiments corresponding to the three
claims in the paper.

Repository organization:

- `pipeline.py`: executes steps 1–5 of the six-step workflow of the paper
  (Figure 1), i.e., the data collection.
- `datalayer.py`: reads and writes input, output, and CWE resource files.
- `util.py`: processes CVE, CVSS, CWE, and GitHub commit data.
- `results.py`: step 6 of the workflow ("generate results"); computes the
  results for RQ1, RQ2, and RQ3.
- `results.ipynb`: notebook interface for inspecting the results.
- `tests/`: pytest unit tests for `util.py` and an end-to-end claims test.
- `requirements.lock`: exact versions used to validate the artifact.
- `requirements-dev.txt` / `requirements-notebook.txt`: optional pytest and
  Jupyter dependencies.
- `output/SNAPSHOT.md`: provenance of the frozen datasets.
- `reproduce.ps1`: the same one-command reproduction for Windows PowerShell.
- `reproduce.sh`: one command that installs the exact environment, runs the
  minimum test, the unit tests and the claim verifier, and saves the output to
  `results/verify.txt`.
- `.env.example`: template for the two optional credentials of the recollection.
- `scripts/verify_claims.py`: automatically checks every number of Claims #1–#3
  against the values reported in the paper (PASS/FAIL).
- `input/target.json`: monitored repositories, CPE products, platforms, and
  versions.
- `output/CVEs.json`: CVEs obtained from NVD CPE queries.
- `output/GHSAs.json`: GitHub Security Advisories obtained for the targets.
- `output/CVEs_UP.json`: merged NVD and GitHub Advisory CVE identifiers.
- `output/CVEs_DT.json`: enriched CVE records used by RQ1 and RQ2.
- `output/CVE_Fixes.json`: fixing-commit metadata used by RQ3.
- `resources/`: CWE List, CWE Top 25, and CWE Top 10 KEV reference data.
- `requirements.txt`: Python dependencies.
- `LICENSE`: Apache License 2.0.

# Selos Considerados (Badges Considered)

The requested badges are **Available Artifacts (SeloD)**, **Functional Artifacts
(SeloF)**, **Sustainable Artifacts (SeloS)**, and **Reproducible Experiments
(SeloR)**.

# Informações básicas (Basic Information)

The artifact is a command-line Python project. It does not build or execute the
monitored upstream applications and does not require Android or iOS toolchains.

Reference/minimum environment:

- CPython 3.10 or newer with `requirements.txt`; the exact versions in
  `requirements.lock` (numpy 2.5.5) need CPython 3.12 or newer;
- Linux, macOS or Windows (Python 3.10+); Linux/macOS use `reproduce.sh`,
  Windows uses `reproduce.ps1` (PowerShell) or WSL;
- one CPU core, 1 GB of available RAM, and 100 MB of available disk space;
- internet access only when rebuilding the datasets with `pipeline.py`;
- no internet access when reproducing the analyses from the included datasets;
- no GPU, Docker, or administrator (sudo) privileges.

Tested environments (offline reproduction, all claims reproduced):

| OS | Python | How it was run |
|---|---|---|
| Ubuntu 24.04 (x86_64) | CPython 3.12 and 3.13 | `bash reproduce.sh` |
| Windows 11 (x86_64), native, no WSL | CPython 3.14 | `reproduce.ps1` or the venv commands below |
| GitHub Actions `ubuntu-latest` and `windows-latest` | CPython 3.12 and 3.13 (`requirements.lock`), 3.10 (`requirements.txt`) | `.github/workflows/ci.yml` on every push |

Package versions: pandas 2.3.3, numpy 2.5.5, requests 2.34.2, cvss 3.6,
tabulate 0.10.0 (full list in `requirements.lock`; install it with
`python -m pip install -r requirements.lock` for an exact environment).

All commands below must be executed from the directory containing this README.
The minimum test normally finishes in less than 5 seconds. Analysis of the
included datasets normally finishes in less than 1 minute. Rebuilding all data
usually takes approximately 5–30 minutes, but API rate limits and network
conditions can make it take longer.

# Dependências (Dependencies)

Python dependencies and their supported version ranges are recorded in
`requirements.txt`:

- `pandas`: tabular analysis and Markdown table generation;
- `requests`: NVD and GitHub HTTP requests;
- `numpy`: numerical dependency used by the analysis stack;
- `cvss`: CVSS 2.0, 3.x, and 4.0 score/severity processing;
- `tabulate`: Markdown rendering of the result tables.

The artifact also accesses these third-party resources:

- NVD CVE API 2.0 (`services.nvd.nist.gov`);
- GitHub REST API (`api.github.com`);
- CWE List version 4.20, included in `resources/CWEListVersion4_20.xml`;
- CWE Top 25 and CWE Top 10 KEV data for 2024 and 2025, included as CSV files
  under `resources/`.

Reproducing the analyses from the committed files under `output/` needs no API
credential. Rebuilding those files requires an NVD API key and a GitHub token
authorized to read the relevant security-advisory and commit endpoints. Obtain
them from the NVD and GitHub account interfaces. No private key or reviewer
credential is included in this repository.

# Preocupações com segurança (Security Concerns)

The analysis-only procedure reads local JSON, CSV, and XML files and does not
execute code from the monitored repositories. The full pipeline makes HTTPS
requests to NVD and GitHub and, by default, writes the new JSON files under
`output-new/`, so the committed snapshot under `output/` is not modified. Only
`python pipeline.py --output-dir output` replaces the snapshot.

Treat `NVD_API_KEY` and `GITHUB_TOKEN` as secrets:

- provide them through environment variables as shown below;
- never commit them, paste them into configuration files, or publish terminal
  output containing them;
- use a dedicated, short-lived, least-privilege GitHub token when possible;
- unset the variables after collection with
  `unset NVD_API_KEY GITHUB_TOKEN`.

The artifact collects public vulnerability, advisory, and commit metadata. It
does not exploit vulnerabilities, scan third-party systems, or execute fixing
commits. Network requests are limited to the configured public upstream
projects and the NVD/GitHub APIs.

# Instalação (Installation)

1. Download the repository archive from the artifact page and extract it, or
   clone the repository using the URL displayed by the hosting service.
2. Enter the artifact directory (the directory containing this README).
3. Create an isolated environment and install the dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Optional: `python -m pip install -r requirements-dev.txt && python -m pytest -q`
runs the unit tests (7 tests, about 1 second). To open `results.ipynb`, install
`requirements-notebook.txt` and run `jupyter notebook results.ipynb`.

On Windows (PowerShell, no WSL needed), the whole reproduction runs with:

```powershell
powershell -ExecutionPolicy Bypass -File reproduce.ps1
```

It does the same as `reproduce.sh` (creates `.venv`, installs
`requirements.lock`, runs the minimum test, the unit tests and the claim
verifier, and saves the output to `results\verify.txt`). Installation is
complete when the last command finishes without an error.

`requirements.txt` gives compatible ranges and `requirements.lock` the exact
versions used to validate the artifact. Installing only `requirements.txt` may
pick newer patch releases (for example, `idna` 3.21 instead of 3.20), which do
not change the results; use `requirements.lock` for an identical environment.

Reference output: `scripts/verify_claims.py` prints one `PASS` line per
checked value and ends with `ALL CLAIMS REPRODUCED`; `reproduce.sh` and
`reproduce.ps1` save that output to `results/verify.txt`. A complete reference
log is committed in `docs/reference_verify.txt`, so a reviewer can compare it
line by line (`diff results/verify.txt <(tail -n +4 docs/reference_verify.txt)`).

Continuous integration: `.github/workflows/ci.yml` runs the minimum test,
`pytest` and `scripts/verify_claims.py` on Linux and Windows for every push;
each run keeps `results/verify.txt` as a downloadable artifact in the
repository's Actions tab.

# Teste mínimo (Minimum Test)

The following offline test validates the Python sources and confirms that the
committed datasets needed by the experiments are readable and have the expected
top-level record counts:

```bash
python -m py_compile pipeline.py datalayer.py util.py results.py
python -c "import json; from pathlib import Path; expected={'CVEs_DT.json': 51, 'CVE_Fixes.json': 16}; actual={name: len(json.loads((Path('output') / name).read_text())) for name in expected}; assert actual == expected, (actual, expected); print('TEST OK:', actual)"
```

Expected output:

```text
TEST OK: {'CVEs_DT.json': 51, 'CVE_Fixes.json': 16}
```

This test requires less than 100 MB of disk, less than 1 GB of RAM, and no
network connection or credentials.

# Experimentos (Experiments)

**One command (recommended):**

```bash
./reproduce.sh
```

It creates `.venv`, installs `requirements.lock`, runs the minimum test, the
unit tests and `scripts/verify_claims.py`, and writes everything to
`results/verify.txt`. The last line must be `ALL CLAIMS REPRODUCED`. It takes
about 1 minute (mostly package installation) and needs internet only for `pip`.

There are two reproduction levels:

1. **Analysis reproduction (recommended for review):** use the committed
   datasets to recompute the paper results. It is offline and takes less than
   one minute.
2. **Full data recollection:** query NVD and GitHub again. Because these are live
   databases, newly published or updated records can differ from the paper's
   frozen snapshot.

The target projects and versions are defined in `input/target.json`. Do not edit
that file when reproducing the paper snapshot. Run each command from this
directory with the virtual environment activated.

To check all three claims at once, run:

```bash
python scripts/verify_claims.py
```

It prints `PASS` for each value reported in the paper and finishes with
`ALL CLAIMS REPRODUCED` (exit status 0) in a few seconds. Pass `1`, `2`, or `3`
to check a single claim.

## Reivindicação #1 — Vulnerability Characteristics (RQ1)

Claim: the workflow identified 51 CVEs. Their severity distribution is 8 Low,
31 Medium, 10 High, and 2 Critical; their CVSS scores range from 1.3 to 9.8,
with mean 5.66, median 5.40, and standard deviation 1.87.

Command:

```bash
python -c "import results; text, table = results.rq1_answer(); print(text); print(table)"
```

Input: `output/CVEs_DT.json`. Expected time: less than 1 minute. Expected
resources: one CPU core and less than 1 GB RAM. The printed summary must report
51 CVEs and the statistics above; the table lists each CVE and its project,
status, severity, score, and CWE identifiers.

Automatic check: `python scripts/verify_claims.py 1` (all lines `PASS`).
Configuration files: none need to be changed; no flags are required.

## Reivindicação #2 — Weakness Categories (RQ2)

Claim: the workflow identified 44 distinct CWE categories. Eight occur in the
2025 CWE Top 25 and ten in the 2024 list; three occur in the CWE Top 10 KEV in
each year.

Command:

```bash
python -c "import results; text, table = results.rq2_answer(); print(text); print(table)"
```

Inputs: `output/CVEs_DT.json` and the three files under `resources/`. Expected
time: less than 1 minute. Expected resources: one CPU core and less than 1 GB
RAM. The printed summary must report 44 CWEs and the Top 25/Top 10 KEV counts
above; the table maps each CWE to projects and CVEs.

Automatic check: `python scripts/verify_claims.py 2` (all lines `PASS`).
Configuration files: none need to be changed; no flags are required.

## Reivindicação #3 — Fixing-Commit Characteristics (RQ3)

Claim: fixing-commit metadata was identified for 16 of the 51 CVEs, represented
by 20 fixing-commit entries. Changed files range from 1 to 44 (mean 6.70,
median 2.00), and total changes range from 2 to 2,595 (mean 313.00, median
48.50). Additions range from 1 to 2,396 (mean 286.15, median 32.00) and
deletions from 0 to 199 (mean 26.85, median 3.50), as in Table 4.

Command:

```bash
python -c "import results; text, table = results.rq3_answer(); print(text); print(table)"
```

Input: `output/CVE_Fixes.json`. Expected time: less than 1 minute. Expected
resources: one CPU core and less than 1 GB RAM. The output summary and table
must reproduce the fixing-commit counts and descriptive statistics above.

Automatic check: `python scripts/verify_claims.py 3` (all lines `PASS`).
Configuration files: none need to be changed; no flags are required.

## Notes on other results in the paper

- The CWE table in the paper (Table 3) is the table printed by Claim #2.
- Interpretation note on the triage states: the paper presents 27 deferred,
  14 requiring adjustment and 10 already analyzed CVEs as triage states. In the
  data these counts are the NVD `vulnStatus` field (`Deferred` 27, `Modified`
  14, `Analyzed` 10), printed in the `Status` column of Claim #1 and checked by
  `scripts/verify_claims.py 1`. The artifact reproduces the counts; the AppSec
  team's decisions based on them are an organizational process outside the
  artifact. This wording will be aligned in the final version of the paper.
- The "TOP 20%" list printed by Claim #2 ranks the CWEs by number of linked
  CVEs and keeps the first 20% (8 of 44); ties at the cut-off keep table order.

## Full Data Recollection (optional, not a claim)

This optional procedure collects a new dataset into `output-new/` (the
committed snapshot in `output/` is kept). Export the two credentials without printing them and start the pipeline:

```bash
export NVD_API_KEY='replace-with-your-key'
export GITHUB_TOKEN='replace-with-your-token'
python pipeline.py            # writes to output-new/ (snapshot in output/ is kept)
unset NVD_API_KEY GITHUB_TOKEN
```

The five collection steps (steps 1–5 of Figure 1 in the paper) are:

1. query NVD using the CPE versions in `input/target.json`;
2. query GitHub Security Advisories for each target;
3. merge NVD and GitHub identifiers;
4. enrich CVEs with CVSS, CWE, and reference data;
5. retrieve statistics for GitHub fixing commits referenced by the CVEs.

Step 6 of Figure 1 ("generate results") is `results.py`, exercised by Claims
#1–#3.

Progress is written to `pipeline.log`; generated data is written under
the directory given by `--output-dir` (default `output-new/`, so the frozen
snapshot described in `output/SNAPSHOT.md` is preserved), together with
`COLLECTION.json` holding the collection start and end time (UTC). Failed
commit lookups are logged as errors in `pipeline.log`.

Credentials: copy `.env.example` for reference. The NVD key is free
(https://nvd.nist.gov/developers/request-an-api-key); for GitHub, a
fine-grained token with access to public repositories only and no extra
permissions (read-only) is enough. Expected resources are one CPU core, less than 1 GB RAM, less than
100 MB disk, and an internet connection. The run usually takes 5–30 minutes,
subject to external API limits. Results can differ from the frozen snapshot
because NVD and GitHub data change over time.

# LICENSE

This artifact is distributed under the Apache License 2.0. See [`LICENSE`](LICENSE)
for the complete terms.
