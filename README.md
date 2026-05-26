# PaperSBSeg2026 - Replication Package

This is a replication package for the paper *Supporting Upstream Vulnerability Triage in Fork-Based Development: A Brazilian Government Experience*. 

This repository contains the data collection and analysis code used to study
security vulnerabilities in selected open-source upstream projects. The project
focuses on mining CVEs and GitHub Security Advisories, enriching them with
severity and weakness metadata, and extracting fixing-commit characteristics for
research analysis.

## Project Overview

The pipeline collects vulnerability data for a curated list of GitHub projects
defined in `input/target.json`. For each target project, it uses CPE metadata to
query the NVD API, retrieves repository security advisories from GitHub, merges
the resulting CVE sets, and enriches each CVE with:

- CVE status and identifier
- CVSS version, vector, score, and severity
- CWE identifiers associated with each vulnerability
- Reference URLs reported by NVD
- GitHub fixing commits linked from CVE references
- Fixing-commit statistics such as changed files, additions, deletions, and
  total changes

The resulting JSON datasets are stored in `output/` and can be used by the
analysis scripts and a notebook to answer the research questions.

## Repository Structure

- `pipeline.py`: Runs the end-to-end mining workflow.
- `datalayer.py`: Loads and saves input, output, and CWE resource files.
- `util.py`: Provides CVE, CVSS, CWE, and GitHub commit helper functions.
- `results.py`: Generates textual summaries and tables for the research
  questions.
- `results.ipynb`: Notebook for inspecting and presenting the computed results.
- `input/target.json`: List of target GitHub repositories, CPE vendors,
  products, target platforms, and versions.
- `output/`: Generated datasets from each pipeline stage.
- `resources/`: CWE reference datasets, including CWE List, CWE Top 25, and CWE
  Top 10 KEV data.
- `requirements.txt`: Python dependencies required by the scripts.

## Data Pipeline

The main workflow in `pipeline.py` is organized into five stages:

1. Mine CVEs from the NVD database for the configured CPE versions.
2. Mine GitHub Security Advisories for each target repository.
3. Merge CVEs discovered through NVD with CVEs linked from GitHub advisories.
4. Retrieve detailed CVE metadata from NVD.
5. Extract fixing-commit information from GitHub commit URLs referenced by CVEs.

Intermediate and final outputs are written as JSON files:

- `output/CVEs.json`: CVEs mined from NVD.
- `output/GHSAs.json`: GitHub Security Advisories mined from GitHub.
- `output/CVEs_UP.json`: Updated CVE lists after merging advisory data.
- `output/CVEs_DT.json`: Detailed CVE records with CVSS, CWE, and references.
- `output/CVE_Fixes.json`: Fixing-commit metadata linked to CVEs.

## Research Questions

The analysis code in `results.py` supports three main research questions:

- RQ1: What are the characteristics of CVEs affecting the upstream projects?
- RQ2: What are the categories of CWEs affecting the upstream projects?
- RQ3: What are the characteristics of fixes for CVEs affecting upstream projects?

## Setup

Create and activate a Python environment, then install the project dependencies:

```bash
python -m venv sbseg_env
source sbseg_env/bin/activate
pip install -r requirements.txt
```

The pipeline requires:

- An NVD API key
- A GitHub API token with access to repository security advisory endpoints

Keep API keys and tokens outside version-controlled files when possible.

## Usage

Run the full mining pipeline with:

```bash
python pipeline.py <NVD_API_KEY> <GITHUB_TOKEN>
```

The pipeline writes progress information to `pipeline.log` and saves the generated
datasets under `output/`.

After the data is collected, use `results.py` or `results.ipynb` to generate the
research summaries and Markdown tables.

## Notes

- The target projects and CPE versions can be changed in `input/target.json`.
- API rate limits may affect execution time; the pipeline includes short pauses
  between requests.
- Existing files in `output/` are generated artifacts and may be overwritten by
  subsequent pipeline runs.
