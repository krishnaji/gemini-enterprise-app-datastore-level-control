#!/usr/bin/env bash
#
# Bash launcher script for Gemini Enterprise Permission Setup
#

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v python3 &> /dev/null; then
    echo "[ERROR] python3 is required but could not be found." >&2
    exit 1
fi

python3 "${SCRIPT_DIR}/setup_ge_permissions.py" "$@"
