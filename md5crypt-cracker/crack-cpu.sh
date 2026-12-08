#!/usr/bin/env bash
# crack-cpu.sh — run the optimized md5crypt cracker on the WMC181 root hash, CPU first.
# Objective: root password of $1$KLL5TRjN$AZbUdF6xQFB9AhRG7vB3B.
#
# Strategy (checks in order, each resumable):
#   1. wordlists already on disk
#   2. a few targeted masks (short mixed -- fast wins if the password is short)
#   The 8-char ?l?l?l?l?l?l?l?l is last because on CPU it is enormous; run it
#   only if the others miss (and prefer --hashcat/GPU for that one).
#
# Usage:
#   bash crack-cpu.sh [jobs]
set -euo pipefail
cd "$(dirname "$0")"
JOBS="${1:-$(nproc)}"
HASH='$1$KLL5TRjN$AZbUdF6xQFB9AhRG7vB3B.'
PY="python3 brute_md5crypt2.py"

echo "== md5crypt cracker (CPU) — WMC181 root =="
echo "== jobs/core: ${JOBS} =="
$PY --selftest

# --- wordlists ------------------------------------------------------------
for wl in rockyou.txt \
          /usr/share/wordlists/rockyou.txt \
          ./wordlists/rockyou.txt \
          ./CN-top1m.txt ./cn-top1m.txt ./CN_full.txt; do
  if [ -f "$wl" ]; then
    echo; echo "== wordlist: $wl =="
    $PY --hash "$HASH" -w "$wl" -j "$JOBS" && { echo FOUND-IN-WORDLIST; exit 0; } || true
  fi
done

writeup() { cat <<'EOF'

== IMPORTANT (what these numbers mean) ==
CPU (this script): measured ~5k H/s per core here; ~40k H/s on a 20-core moLab.
  - ?l x6  (308M)  ~ 16-50 min
  - ?l x8  (2.08e11)  => CPU: WEEKS. STOP here and use the GPU hashcat mode 500.
GPU (hashcat, RTX PRO 6000): ~106 MH/s => ?l x8 completes in ~33 min of runtime.
After unlocking the GPU session, run:
  python3 brute_md5crypt2.py --hash '$HASH' --hashcat -m '?l?l?l?l?l?l?l?l'
EOF
}

# --- targeted masks (fast, high-value) -------------------------------------
muscle=(
  '?l?l?l?l?l?l'        # 6x lowercase  (308M)
  '?l?l?l?l?l?l?l'      # 7x lowercase  (8.0e9)
  '?d?d?d?d?d?d'        # 6x digits     (1M) -- CMCC routers often numeric
  '?l?d?l?d?l?d?l?d'    # alternate L/D 8  (4.6e8)
  '?l?l?l?l?l?l?d?d'    # 6 letters + 2 digits (4.58e10)
)
for m in "${muscle[@]}"; do
  echo; echo "== mask: $m =="
  $PY --hash "$HASH" -m "$m" -j "$JOBS" && { echo "FOUND-IN-MASK $m"; exit 0; } || true
done

# --- CMCC vendor charset (?1 = lowercase+digits) --------------------------
# observed patterns: web k6d3npxa, wifi a4c7m7q2  => lowercase+digit mixes
C1='abcdefghijklmnopqrstuvwxyz0123456789'
cmcc_muscle=(
  '?1?1?1?1?1?1?1'        # 7 L+D   (5.0e10)
  '?l?d?l?d?l?l?l?l'      # exact k6d3npxa shape (4.6e9)
  '?l?d?l?d?l?d?l?d'      # exact a4c7m7q2 shape (4.6e8)
)
for m in "${cmcc_muscle[@]}"; do
  echo; echo "== CMCC mask: $m =="
  $PY --hash "$HASH" -m "$m" --chars1 "$C1" -j "$JOBS" \
      && { echo "FOUND-IN-CMCC-MASK $m"; exit 0; } || true
done

# 8-char lowercase is the leading hypothesis; on CPU it is not practical.
writeup
echo "== NOTE: wordlist + short masks exhausted without a hit. =="
echo "== Next: 8-char ?l?l?l?l?l?l?l?l — recommend the GPU hashcat path. =="
exit 2
