# md5crypt ($1$) cracker suite — WMC181 root password

Target: TP-LINK WMC181 (CMCC) root console hash from firmware `etc/passwd`
(verified byte-exact, 2026-12-06):

- **20210709 build (router LIVE):** `$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B.`
- 20210511 build: `$1$3C/i/pt4$0BuAGP61nFdfgYMN93n5p.`

Status: dictionaries + 6× lowercase fully exhausted on CPU (0 hits) → password
is ≥7 chars and needs GPU. Full detail in `md5crypt-cracker/README.md`.

## GPU one-shot (recommended) — clone → run → answer

On an NVIDIA box (Ubuntu; RTX 3090 works great):

```bash
git clone https://github.com/redmi44xempat-spec/hash-root
cd hash-root
bash run-gpu.sh
```

`run-gpu.sh` → `md5crypt-cracker/crack-gpu.sh`: checks driver/OpenCL, installs
hashcat if missing, benchmarks mode 500, then runs `?l`×7 → `?l`×8 → mixed
masks against both hashes. Result to `/tmp/wmc181_md5crypt.pot`.

## CPU fallback (no GPU)

```bash
cd md5crypt-cracker
bash crack-cpu.sh $(nproc)
```

## Structure

- `md5crypt-cracker/` — everything: scripts, native-C backend, hashes
