#!/usr/bin/env bash
# run-gpu.sh — one-shot entry point: clone -> bash run-gpu.sh -> crack.
# Delegates to the GPU cracker inside md5crypt-cracker/.
set -euo pipefail
cd "$(dirname "$0")"
exec bash md5crypt-cracker/crack-gpu.sh "$@"
