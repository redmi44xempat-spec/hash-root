#!/usr/bin/env bash
# crack-gpu.sh — one-command crack on an NVIDIA GPU box (Ubuntu, RTX 3090/any).
# git clone … && cd hash-root && bash md5crypt-cracker/crack-gpu.sh
#
# Steps: check driver/OpenCL -> ensure hashcat (apt or source build) ->
#   quick mode-500 benchmark -> run masks from cheap to big for BOTH real
#   WMC181 root hashes -> print FOUND + potfile.
# Everything resumable: --skip is persisted by hashcat in the potfile path.
set -euo pipefail
cd "$(dirname "$0")"

HASHES_FILE="hashlist.txt"
POT="/tmp/wmc181_md5crypt.pot"
LOG="/tmp/wmc181_gpu.log"

log(){ echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }

echo "=================================================================="
echo " WMC181 md5crypt GPU cracker (RTX-3090 friendly, mode 500)"
echo "=================================================================="
echo "hashes:"; cat "$HASHES_FILE"

# ---- 1. NVIDIA driver / OpenCL ------------------------------------------
if ! command -v nvidia-smi >/dev/null 2>&1; then
  echo "[!] nvidia-smi missing. Install NVIDIA driver + OpenCL, e.g.:"
  echo "    sudo apt-get update && sudo apt-get install -y nvidia-driver-535 ocl-icd-libopencl1"
  echo "    then REBOOT, then re-run this script."
  exit 1
fi
nvidia-smi --query-gpu=name,memory.total --format=csv,noheader | head -3 | tee -a "$LOG"

# ---- 2. hashcat ----------------------------------------------------------
install_hashcat(){
  log "installing hashcat via apt..."
  sudo apt-get update -qq
  sudo apt-get install -y -qq hashcat 2>/dev/null && command -v hashcat && return 0
  log "apt failed; building from source..."
  cd /tmp
  rm -rf hashcat && git clone --depth 1 https://github.com/hashcat/hashcat.git >/dev/null 2>&1
  cd hashcat && make -j"$(nproc)" >/dev/null 2>&1 && sudo make install >/dev/null 2>&1
  command -v hashcat
}
if ! command -v hashcat >/dev/null 2>&1; then
  install_hashcat || { echo "[!] hashcat install failed — see log $LOG"; exit 1; }
fi
log "hashcat: $(hashcat --version | head -1)"

# ---- 3. benchmark mode 500 ----------------------------------------------
log "benchmark md5crypt (mode 500)..."
BENCH=$(hashcat -m 500 -b --opencl-info 2>/dev/null | grep -oE '[0-9.]+ *[kMG]*H/s' | tail -1 || true)
log "GPU rate ~ ${BENCH:-undetected}"

# ---- 4. attacks ---------------------------------------------------------
echo "=================================================================="
echo " Target: hash #1 = rootfs-20210709 (router LIVE now) — primary"
echo "      #2 = rootfs-20210511"
echo " Note: 6x lowercase ALREADY exhausted on CPU (0 hits) -> start at 7L."
echo "=================================================================="
# hash1 only for the primary run; hash2 appended after (both in hashlist).
# Masks: cheap -> big. Add/remove freely.
MASKS=(
  '?l?l?l?l?l?l?l'          # 7L        8.0e9
  '?l?l?l?l?l?l?d'          # 6L1D     3.1e9
  '?l?l?l?l?l?l?l?l'        # 8L        2.1e11
  '?l?l?l?l?l?l?d?d'        # 6L2D     3.1e10
  '?l?l?l?l?l?l?l?d'        # 7L1D     8.0e10
)

# CMCC vendor charset: lowercase + digits (observed patterns k6d3npxa, a4c7m7q2)
C21='abcdefghijklmnopqrstuvwxyz0123456789'
C2_MASKS=(
  '?1?1?1?1?1?1?1'          # 7 chars L+D    perm of {l,d}   -> ~5.0e10
  '?1?1?1?1?1?1?1?1'        # 8 chars L+D                      -> ~2.8e12
  '?l?d?l?d?l?l?l?l'        # exact k6d3npxa shape              -> ~4.6e9
  '?l?d?l?d?l?d?l?d'        # exact a4c7m7q2 shape              -> ~4.6e8
)

H1=$(head -1 "$HASHES_FILE")
# stage A: plain lowercase/digit-only masks
for m in "${MASKS[@]}"; do
  log "== mask: $m =="
  if hashcat -m 500 -a 3 "$H1" "$m" --potfile-path "$POT" \
       --status --status-timer=30 2>&1 | tee -a "$LOG" | grep -qE "Cracked|:$"; then
    echo "******* FOUND !!! *******"
    cat "$POT"
    exit 0
  fi
  # hashcat status shows progress; resume later with same command
done

# stage B: CMCC charset (?1 = lowercase+digits) + exact shape masks
for m in "${C2_MASKS[@]}"; do
  log "== CMCC mask: $m (-1 $C21) =="
  if hashcat -m 500 -a 3 "$H1" "$m" -1 "$C21" --potfile-path "$POT" \
       --status --status-timer=30 2>&1 | tee -a "$LOG" | grep -qE "Cracked|:$"; then
    echo "******* FOUND (CMCC charset) !!! *******"
    cat "$POT"
    exit 0
  fi
  # hashcat status shows progress; resume later with same command
done

echo "=== second hash (20210511) ==="
H2=$(sed -n 2p "$HASHES_FILE")
for m in "${MASKS[@]}" "${C2_MASKS[@]}"; do
  log "== mask: $m (hash2) =="
  if hashcat -m 500 -a 3 "$H2" "$m" -1 "$C21" --potfile-path "$POT.2" \
       --status --status-timer=30 2>&1 | tee -a "$LOG" | grep -qE "Cracked|:$"; then
    echo "******* FOUND (hash2) !!! *******"
    cat "$POT.2"
    exit 0
  fi
done

echo "ALL-DONE-NO-HIT (logs: $LOG, pot: $POT)"
exit 2
