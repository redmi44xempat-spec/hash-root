# md5crypt ($1$) cracker — WMC181 root password

Target hash (root console, WMC181 CMCC Android/CMCC firmware):

```
$1$KLL5TRjN$AZbUdF6xQFB9AhRG7vB3B.
```

Salt: `KLL5TRjN`. All dictionaries (rockyou, CN, derivations) returned 0 hits —
the likely password is a random 8-char lowercase string (patterns seen on the
device: web `k6d3k8*`, WiFi `a4c7m7q2*`).

## Files

| File | Purpose |
|------|---------|
| `brute_md5crypt2.py`   | **optimized** cracker (CPU native-C + GPU hashcat) — recommended |
| `crack-cpu.sh`         | one-shot runner: wordlists → short masks → 8-char; just run it |
| `brute_md5crypt.py`    | simpler pure-Python cracker (fallback, ~220 H/s/core) |
| `brute_md5crypt_onefile.py` | pure-Python one-file (easiest to paste into moLab/marimo) |
| `md5crypt.py`          | verified pure-Python MD5-crypt core |
| `md5c2.c`              | native C backend source (embedded in brute_md5crypt2.py) |
| `root.hash`            | the target hash (passwd line) |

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
hashcat -m 500 -a 3 '$1$KLL5TRjN$AZbUdF6xQFB9AhRG7vB3B.' '?l?l?l?l?l?l?l?l' \
  --potfile-path=/tmp/hashcat.pot --status --status-timer 15 -w 2
```

## Performance reality (important)

With `brute_md5crypt2.py`'s native backend (~3.2–5k H/s/core):

- wordlist and ≤6–7 char masks: practical on CPU (6x `?l` ≈ 16–50 min).
- **`?l`×8 = 26⁸ ≈ 2.08e11 → CPU (even native-C): WEEKS.** Use `--hashcat`
  (GPU): at ~106 MH/s it completes in ~33 min of runtime. On the moLab
  sandbox, remember the burst-idle governor if the GPU stays at 100%.

## Resume & output

- `.pos` file tracks per-mask progress; re-run the same command to resume
  (use `--no-resume` to restart). Path = `{--out stem or 'brute'}.pos`.
- On success the plaintext is printed and appended to `md5crypt.pot` as
  `hash:plaintext`; `--out FILE` writes just the plaintext.
- Exit codes: `0` found, `2` not found in the attempted space.

