"""Run all local checks and stop at the first failure: python check.py"""
import subprocess
import sys
from pathlib import Path

CHECKS = (
    ("ruff", "check", "."),
    ("mypy",),
    ("pytest",),
)


def main() -> int:
    root = Path(__file__).resolve().parent
    for check in CHECKS:
        print(f"== {' '.join(check)}", flush=True)
        code = subprocess.run([sys.executable, "-m", *check], cwd=root).returncode
        if code != 0:
            print(f"FAILED: {check[0]}", flush=True)
            return code
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
