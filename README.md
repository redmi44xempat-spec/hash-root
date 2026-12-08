# md5crypt ($1$) cracker suite — WMC181 root password

Target: TP-LINK WMC181 (CMCC) root console hash from firmware `etc/passwd`
(verified byte-exact, 2026-12-06):

- **20210709 build (router LIVE):** `$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B.`
- 20210511 build: `$1$3C/i/pt4$0BuAGP61nFdfgYMN93n5p.`

Status: dictionaries + 6× lowercase fully exhausted on CPU (0 hits) → password
is ≥7 chars and needs GPU. Full detail in `md5crypt-cracker/README.md`.

## GPU one-shot — Linux (any NVIDIA / RTX 3090)

```bash
git clone https://github.com/redmi44xempat-spec/hash-root
cd hash-root
bash run-gpu.sh
```

`run-gpu.sh` → `md5crypt-cracker/crack-gpu.sh`: checks driver/OpenCL, installs
hashcat if missing, benchmarks mode 500, then runs `?l`×7 → `?l`×8 → mixed
masks against both hashes. Result to `/tmp/wmc181_md5crypt.pot`.

## GPU one-shot — Windows (AMD **and** NVIDIA)

```text
git clone https://github.com/redmi44xempat-spec/hash-root
cd hash-root
.\run-gpu.bat
```
- In **Windows PowerShell** you must prefix with `.\` : `.\run-gpu.bat`
  (PowerShell refuses to run scripts from the current folder without it).
- In classic **cmd.exe** you can just type `run-gpu.bat` (no prefix needed).
- Pure-PowerShell alternative (no .bat):
  `powershell -ExecutionPolicy Bypass -File md5crypt-cracker\crack-gpu.ps1`

`run-gpu.bat` (at the repo root) delegates to `md5crypt-cracker\crack-gpu.bat`.
`crack-gpu.bat` / `crack-gpu.ps1` live **inside** `md5crypt-cracker\`, not at
the root — so from the root use `run-gpu.bat`, or `cd md5crypt-cracker` and
call them there.

hashcat handles all GPUs (NVIDIA CUDA/OpenCL + AMD OpenCL); the scripts
auto-download hashcat 6.2.6, list devices, benchmark, and run the masks.
Result to `%TEMP%\wmc181_md5crypt.pot`. For AMD, install the current
Adrenalin driver (ships OpenCL).

## CPU fallback (no GPU)

```bash
# Linux
cd md5crypt-cracker
bash crack-cpu.sh $(nproc)
```
```bat
:: Windows
cd md5crypt-cracker
crack-cpu.bat
```

## Structure

- `md5crypt-cracker/` — everything: scripts, native-C backend, hashes
