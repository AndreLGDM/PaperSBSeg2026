"""End-to-end check: the committed datasets reproduce the paper's claims."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_all_claims_reproduced():
    run = subprocess.run([sys.executable, "scripts/verify_claims.py"], cwd=ROOT,
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "ALL CLAIMS REPRODUCED" in run.stdout
