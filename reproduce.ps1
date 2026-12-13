# One-command reproduction on Windows PowerShell (offline after pip install).
# Usage: powershell -ExecutionPolicy Bypass -File reproduce.ps1
$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
Set-Location $PSScriptRoot
$py = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" }
& $py -m venv .venv
$venvPy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $venvPy -m pip install -q --upgrade pip
& $venvPy -m pip install -q -r requirements.lock -r requirements-dev.txt
New-Item -ItemType Directory -Force -Path results | Out-Null
& {
  "== Minimum test"
  & $venvPy -m py_compile pipeline.py datalayer.py util.py results.py
  & $venvPy -c "import json; from pathlib import Path; expected={'CVEs_DT.json': 51, 'CVE_Fixes.json': 16}; actual={name: len(json.loads((Path('output') / name).read_text(encoding='utf-8'))) for name in expected}; assert actual == expected, (actual, expected); print('TEST OK:', actual)"
  "== Unit tests"
  & $venvPy -m pytest -q
  "== Claims"
  & $venvPy scripts/verify_claims.py
} 2>&1 | Tee-Object -FilePath results\verify.txt
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
