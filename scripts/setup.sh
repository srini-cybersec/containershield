#!/usr/bin/env bash
# Bootstrap a local development environment for ContainerShield.
set -euo pipefail

PYTHON="${PYTHON:-python3}"

echo "[*] Creating virtual environment (.venv)"
"$PYTHON" -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

echo "[*] Installing development dependencies"
pip install --upgrade pip
pip install -r requirements-dev.txt

echo "[*] Installing ContainerShield in editable mode"
pip install -e .

echo "[*] Running the test suite"
pytest tests/ -q

echo
echo "[+] Setup complete. Try:"
echo "    containershield scan examples/samples/"
