# md5crypt ($1$) cracker — WMC181 root password

Target hashes (verified byte-exact from firmware `etc/passwd`, 2026-12-06):

| build | hash | status |
|-------|------|--------|
| **20210709 (router LIVE)** | `$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B.` | primary |
| 20210511 | `$1$3C/i/pt4$0BuAGP61nFdfgYMN93n5p.` | secondary |

> NOTE: a `…AhRG7vB3B.` (transposed `Bv`) variant appears in earlier notes but
> was **not** found in any firmware — it is excluded. Salt `KLL5TRjN`.
> All dictionaries (rockyou, CN, derivations) returned 0 hits; **6× `?l`
> (26⁶=308M) is now fully exhausted = 0 hits** → the password is ≥7 chars,
> most likely lowercase / mixed — that is exactly the GPU zone.

## Quickstart — GPU in 3 commands (RTX 3090 / any NVIDIA, Ubuntu)

```bash
git clone https://github.com/redmi44xempat-spec/hash-root
cd hash-root
bash md5crypt-cracker/crack-gpu.sh
```

`crack-gpu.sh` automatically: checks NVIDIA driver/OpenCL → installs hashcat
(apt, else builds from source) → benchmarks mode 500 → runs `?l`×7 → `?l`×8 →
mixed masks against **both** real hashes, writing results to
`/tmp/wmc181_md5crypt.pot`. Logo & status snapshot on the console.

## Quickstart — Windows GPU (AMD **and** NVIDIA)

Same repo, no Linux needed. hashcat supports **all** GPUs via OpenCL/CUDA:
NVIDIA (CUDA + OpenCL) and AMD (OpenCL, via `kfd`/amdgpu driver). Two options:

```text
git clone https://github.com/redmi44xempat-spec/hash-root
cd hash-root
.\run-gpu.bat          # Windows PowerShell (note the .\ prefix)
```
- PowerShell requires the `.\` prefix to run a script from the current folder.
- In classic **cmd.exe** you can just type `run-gpu.bat`.
- Pure-PowerShell alternative:
  `powershell -ExecutionPolicy Bypass -File md5crypt-cracker\crack-gpu.ps1`
- `run-gpu.bat` (repo root) delegates to `crack-gpu.bat` in this folder.

`crack-gpu.bat`/`crack-gpu.ps1` will: auto-download hashcat 6.2.6 (needs
7-Zip for the `.7z`, or `choco install hashcat` / `winget install hashcat`) →
list your OpenCL devices (NVIDIA/AMD) → benchmark mode 500 → run `?l`×7 →
`?l`×8 → mixed masks against **both** real hashes, writing results to
`%TEMP%\wmc181_md5crypt.pot`.

> **AMD on Windows note:** install current AMD driver (Adrenalin), which ships
> an OpenCL runtime. hashcat will then see `AMD/ATI` devices in `hashcat -I`.
> No extra SDK needed. NVIDIA needs the regular Game Ready / Studio driver
> (comes with OpenCL + CUDA support).

### Custom charset — CMCC vendor patterns (`?1`)

Observed device passwords follow lowercase+digit patterns (web `k6d3npxa`,
wifi `a4c7m7q2`). All runners now also try a **CMCC custom charset**
`?1 = abcdefghijklmnopqrstuvwxyz0123456789` on these masks:

```text
?1?1?1?1?1?1?1        # 7 chars L+D    (~5.0e10)
?1?1?1?1?1?1?1?1      # 8 chars L+D    (~2.8e12)
?l?d?l?d?l?l?l?l      # exact k6d3npxa shape
?l?d?l?d?l?d?l?d      # exact a4c7m7q2 shape
```

Manual, via `brute_md5crypt2.py` (CPU, native-C):

```bash
python3 brute_md5crypt2.py -m '?1?1?1?1?1?1?1' --chars1 abcdefghijklmnopqrstuvwxyz0123456789 -j $(nproc)
```

Via hashcat (GPU):

```bash
hashcat -m 500 -a 3 '$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B.' '?1?1?1?1?1?1?1' \
  -1 abcdefghijklmnopqrstuvwxyz0123456789
```

All five runners (`crack-gpu.sh/.bat/.ps1`, `crack-cpu.sh/.bat`) run these
masks automatically after the plain lowercase ones.

### Windows CPU fallback (no GPU)

```bat
crack-cpu.bat
```

Uses `brute_md5crypt2.py` — on Windows it auto-detects `gcc`/MinGW and builds
the native backend as a `.dll` (falls back to pure Python if no compiler).

## Files

| File | Purpose |
|------|---------|
| `crack-gpu.sh`         | **Linux/GPU one-shot (hashcat)** — clone → run → answer |
| `crack-gpu.bat`        | Windows GPU one-shot (hashcat, AMD+NVIDIA) |
| `crack-gpu.ps1`        | Windows GPU one-shot, PowerShell, both hashes + devices |
| `crack-cpu.sh`         | Linux CPU runner: wordlists → short masks (no GPU needed) |
| `crack-cpu.bat`        | Windows CPU runner (native-C → .dll, or pure-Python) |
| `brute_md5crypt2.py`   | optimized cracker (CPU native-C + GPU hashcat), cross-platform |
| `brute_md5crypt.py`    | simpler pure-Python cracker (fallback, ~220 H/s/core) |
| `brute_md5crypt_onefile.py` | pure-Python one-file (easiest to paste into moLab/marimo) |
| `md5crypt.py`          | verified pure-Python MD5-crypt core |
| `md5c2.c`              | native C backend source (embedded in brute_md5crypt2.py) |
| `root.hash`            | target hash #1 (passwd line) |
| `hashlist.txt`         | both real hashes for hashcat / crack-gpu.* |

The MD5-crypt implementation was verified **byte-for-byte** against:
`openssl passwd -1`, passlib, and the canonical FreeBSD md5crypt.c structure.
`python3 brute_md5crypt2.py --selftest` verifies both backends.

## Optimized backend (`brute_md5crypt2.py`)

At first run it **auto-compiles an embedded native-C MD5+md5crypt backend**
(needs `gcc`; otherwise falls back to pure Python). Measured:

- pure Python: ~220 H/s/core
- **native C: ~3.2–5k H/s/core** (threaded via ctypes, GIL-released;
  ~5k H/s here on 2 cores, ~40k H/s on a 20-core moLab)
- **GPU via hashcat mode 500: ~106 MH/s** on the RTX PRO 6000

`brute_md5crypt2.py` embeds the C source → auto-compiles to
`$TMPDIR/md5c2_cache/md5c2.so` (cached) → works on any Python 3.9+ with gcc.

## Usage

```bash
# sanity-check (pure + native)
python3 brute_md5crypt2.py --selftest

# one-shot: wordlists + short masks + 8-char guidance   <-- START HERE
bash crack-cpu.sh $(nproc)

# wordlist
python3 brute_md5crypt2.py -w rockyou.txt -j $(nproc)

# brute-force a mask (native C; fine up to ~6-7 positions on CPU)
python3 brute_md5crypt2.py -m '?l?l?l?l?l?l' -j $(nproc)
python3 brute_md5crypt2.py -m '?1?l?l?l?l?l' --chars1 'k6d3npxa' -j $(nproc)

# GPU brute-force via hashcat (THE way for 7-8 char spaces)
python3 brute_md5crypt2.py --hashcat -m '?l?l?l?l?l?l?l?l'
```

Manual hashcat on the sandbox (proven ~106 MH/s on the RTX PRO 6000):

```bash
hashcat -m 500 -a 3 '$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B.' '?l?l?l?l?l?l?l?l' \
  --potfile-path=/tmp/hashcat.pot --status --status-timer 15 -w 2
```

## Performance reality (important)

With `brute_md5crypt2.py`'s native backend (~3.2–5k H/s/core):

- wordlist and ≤6–7 char masks: practical on CPU (6x `?l` ≈ 16–50 min).
- **`?l`×8 = 26⁸ ≈ 2.08e11 → CPU (even native-C): WEEKS.** Use `--hashcat`
  (GPU): at ~106 MH/s it completes in ~33 min of runtime. On the moLab
  sandbox, remember the burst-idle governor if the GPU stays at 100%.

Expected GPU ETA (mode 500, ~100 MH/s — RTX 3090 class):

| mask | space | ETA |
|------|-------|-----|
| `?l`×7 | 8.0e9 | ~1.5 min |
| 6L1D | 3.1e9 | ~0.5 min |
| `?l`×8 | 2.1e11 | ~33 min |
| 6L2D | 3.1e10 | ~5 min |
| 7L1D | 8.0e10 | ~13 min |

## Resume & output

- `.pos` file tracks per-mask progress; re-run the same command to resume
  (use `--no-resume` to restart). Path = `{--out stem or 'brute'}.pos`.
- On success the plaintext is printed and appended to `md5crypt.pot` as
  `hash:plaintext`; `--out FILE` writes just the plaintext.
- Exit codes: `0` found, `2` not found in the attempted space.

