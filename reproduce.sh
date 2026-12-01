#!/usr/bin/env bash
# One-command reproduction of the paper results (offline, ~1 minute).
# Creates .venv, installs the exact tested versions, runs the minimum test,
# the unit tests and the claim verifier, and saves the output to results/verify.txt.
set -euo pipefail
cd "$(dirname "$0")"
PYTHON="${PYTHON:-python3}"
"$PYTHON" -m venv .venv
. .venv/bin/activate
python -m pip install -q --upgrade pip
python -m pip install -q -r requirements.lock -r requirements-dev.txt
mkdir -p results
{
  echo "== Minimum test"
  python -m py_compile pipeline.py datalayer.py util.py results.py
  python -c "import json; from pathlib import Path; expected={'CVEs_DT.json': 51, 'CVE_Fixes.json': 16}; actual={name: len(json.loads((Path('output') / name).read_text())) for name in expected}; assert actual == expected, (actual, expected); print('TEST OK:', actual)"
  echo "== Unit tests"
  python -m pytest -q
  echo "== Claims"
  python scripts/verify_claims.py
} 2>&1 | tee results/verify.txt
