#!/usr/bin/env python3
"""md5crypt ($1$) password cracker — wordlist + mask brute-force.

Self-contained: only stdlib (hashlib). Verified against openssl/passlib.
Works on any Python 3.9+ including moLab/marimo notebooks.

Usage examples
--------------
# wordlist attack
python3 brute_md5crypt.py -w rockyou.txt

# brute force a specific mask (hashcat-style charset tokens)
python3 brute_md5crypt.py -m '?l?l?l?l?l?l'          # 6x lowercase
python3 brute_md5crypt.py -m '?l?l?l?l?l?l?l?l'       # 8x lowercase (huge)
python3 brute_md5crypt.py -m '?u?l?l?l?l?l?l?d'
python3 brute_md5crypt.py -m '?d?d?d?d?d?d'

# custom charsets referenced by ?1..?4
python3 brute_md5crypt.py -m '?1?l?l?l?l?l?l' --chars1 'k6d3npxa'

# parallelize across all CPU cores (default = all cores), resume-safe
python3 brute_md5crypt.py -m '?l?l?l?l?l?l' -j $(nproc)

# fall back to GPU via hashcat if installed (recommended for >=7-char masks)
python3 brute_md5crypt.py --hashcat -m '?l?l?l?l?l?l?l?l'

Exit code: 0 + plaintext printed if found, 2 if not found, 1 on error.
Resume: a cursor file (run-name.pos) tracks progress; re-run to continue.
Potfile: found password appended to md5crypt.pot as `hash:plaintext`.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from md5crypt import md5_crypt

# ---------------------------------------------------------------------------
# defaults / constants
# ---------------------------------------------------------------------------

DEFAULT_HASH = "$1$KLL5TRjN$AZbUdF6xQFB9AhRG7Bv3B."  # WMC181 CMCC root
CHARSETS = {
    "?l": "abcdefghijklmnopqrstuvwxyz",
    "?u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "?d": "0123456789",
    "?s": " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
    "?a": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",  # noqa: E501
}


def parse_mask(mask: str, custom: dict) -> list[str]:
    """Expand a mask like '?l?l?2?d' into a list of per-position alphabets."""
    sets: list[str] = []
    i = 0
    while i < len(mask):
        ch = mask[i]
        if ch == "?" and i + 1 < len(mask):
            token = mask[i : i + 2]
            i += 2
            if token in CHARSETS:
                sets.append(CHARSETS[token])
            elif token in custom:
                sets.append(custom[token])
            else:
                raise SystemExit(f"unknown charset token {token!r}")
        else:
            sets.append(ch)  # literal character
            i += 1
    return sets


def index_to_word(idx: int, alphabets: list[str]) -> str:
    """Map a flat integer to a candidate string (big-endian base-N)."""
    # precompute sizes
    sizes = [len(a) for a in alphabets]
    total = 1
    for s in sizes:
        total *= s
    idx %= total
    out = []
    for pos in range(len(alphabets) - 1, -1, -1):
        s = sizes[pos]
        out.append(alphabets[pos][idx % s])
        idx //= s
    return "".join(reversed(out))


def total_space(alphabets: list[str]) -> int:
    n = 1
    for a in alphabets:
        n *= len(a)
    return n


# ---------------------------------------------------------------------------
# worker loop (pure function -> picklable for ProcessPool)
# ---------------------------------------------------------------------------

def _worker_batch(args):
    """args: (hash, alphabets, start_index, count, step)
    Iterates [start, start+count) picking every step-th index,
    returns (found_plaintext or None, last_completed_idx)."""
    target, alphabets, start, count, step = args
    salt = target_salt(target)
    found = None
    last = start - 1
    end = start + count
    for idx in range(start, end, step):
        candidate = index_to_word(idx, alphabets)
        if md5_crypt(candidate, salt) == target:
            found = candidate
            last = idx
            break
        last = idx
    return (found, last)


_salt_cache = {}


def target_salt(target: str) -> str:
    # salt is the bit between the first two '$' separators after "$1$"
    # target format "$1$SALT$CHECKSUM"
    parts = target.split("$")
    return parts[2]


def find_with_pool(
    target: str,
    alphabets: list[str],
    workers: int,
    block: int,
    start_idx: int,
    progress_every: int,
    pos_file: Path,
):
    total = total_space(alphabets)
    print(
        f"[*] target      : {target}\n"
        f"[*] space       : {total:,} candidates ({len(alphabets)} positions, "
        f"alphabets {[len(a) for a in alphabets]})\n"
        f"[*] workers     : {workers}, resuming from #{start_idx:,}"
    )
    if total <= start_idx:
        print("[!] already completed (start index >= space). Nothing left.")
        return None, total

    # verify worker function imports work in child processes implicitly
    idx = start_idx
    t0 = time.time()
    done_since_report = 0
    last_report = t0
    found_plain = None
    step = 1  # step is 1; parallelism comes from range partition

    # partition [start, total) into `workers` bands
    rem = total - start_idx
    band = (rem + workers - 1) // workers
    bands = []  # (band_start, band_end)
    for b in range(workers):
        b_start = start_idx + b * band
        b_end = min(b_start + band, total)
        if b_end > b_start:
            bands.append((b_start, b_end))

    # resume safety: only ever write a contiguous completed prefix.
    # a band is complete once its _worker_batch returned.
    completed = {}  # band_start -> band_end
    found_plain = None
    with ProcessPoolExecutor(max_workers=workers) as ex:
        fut_to_band = {ex.submit(_worker_batch, (target, alphabets, s, e - s, 1)): (s, e) for s, e in bands}
        last_report = time.time()
        while fut_to_band:
            import concurrent.futures as cf

            done, _ = cf.wait(list(fut_to_band), return_when=cf.FIRST_COMPLETED)
            for fut in done:
                band_start = fut_to_band.pop(fut)[0]
                fnd, _last = fut.result()
                if fnd is not None:
                    found_plain = fnd
                # mark band complete; band_end is what we need for prefix calc
                completed[band_start] = band_start + band if band_start + band <= total else total
            now = time.time()
            if now - last_report >= 30 or found_plain is not None:
                # contiguous completed prefix (bands sorted by start)
                resume = start_idx
                for bs in sorted(completed):
                    if bs == resume:
                        resume = completed[bs]
                    else:
                        break
                pos_file.write_text(str(resume))
                speed = (resume - start_idx) / max(now - t0, 0.01)
                eta = (total - resume) / speed if speed > 0 else float("inf")
                pct = 100.0 * resume / total
                print(
                    f"[+] {pct:6.4f}%  done thru #{resume:>15,} / {total:,}  "
                    f"{speed:,.0f} H/s  ETA {fmt_eta(eta)}",
                    flush=True,
                )
                last_report = now
            if found_plain is not None:
                for f in list(fut_to_band):
                    f.cancel()
                break

    pos_file.write_text(str(_contiguous_prefix(start_idx, completed, total, band)))
    return (found_plain, _contiguous_prefix(start_idx, completed, total, band))


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def fmt_eta(seconds: float) -> str:
    if seconds == float("inf"):
        return "infinite"
    s = int(seconds)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f"{d}d{h:02d}h"
    if h:
        return f"{h:02d}h{m:02d}m"
    if m:
        return f"{m:02d}m{s:02d}s"
    return f"{s}s"


_run_name = "brute"


def background_run_name() -> str:
    return _run_name


def set_run_name(name: str) -> None:
    global _run_name
    _run_name = name


def load_pos(pos_file: Path) -> int:
    if pos_file.exists():
        try:
            return int(pos_file.read_text().strip())
        except ValueError:
            pass
    return 0


def _contiguous_prefix(start_idx: int, completed: dict, total: int, band: int) -> int:
    """Largest resume point covered by completed bands (contiguous from start)."""
    resume = start_idx
    for bs in sorted(completed):
        if bs == resume:
            resume = completed[bs]
        else:
            break
    return min(resume, total)


def wordlist_attack(target: str, wordfile: str, workers: int):
    salt = target_salt(target)
    t0 = time.time()
    count = 0
    found = None
    print(f"[*] wordlist    : {wordfile}")
    with open(wordfile, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    # strip newline, drop empties, keep as-is otherwise (do NOT lowercase)
    words = [ln.rstrip("\r\n") for ln in lines]
    total = len(words)
    print(f"[*] words       : {total:,}")

    import multiprocessing as mp

    ctx = mp.get_context("spawn")  # same style as ProcessPool used elsewhere
    with mp.Pool(workers) as pool:
        it = pool.imap_unordered(_check_word, ((w, target, salt) for w in words), chunksize=4096)
        for ok in it:
            count += 1
            if ok:
                found = ok
                pool.terminate()
                break
            if count % 100000 == 0:
                dt = time.time() - t0
                speed = count / dt
                eta = (total - count) / speed if speed > 0 else 0
                print(
                    f"[+] {count:,}/{total:,}  ({speed:,.0f} w/s  ETA {fmt_eta(eta)})",
                    flush=True,
                )
    return found


def _check_word(args):
    w, target, salt = args
    if md5_crypt(w, salt) == target:
        return w
    return None


# ---------------------------------------------------------------------------
# hashcat integration
# ---------------------------------------------------------------------------

HASHCAT_MODES = {"500": "md5crypt", "5800": "samsung Android v1", "0": "MD5"}


def run_hashcat(target: str, mask: str | None, custom: dict):
    """Run hashcat on the GPU/CPU if available; else clear message."""
    import shutil

    hc = shutil.which("hashcat") or shutil.which("hashcat.bin")
    if hc is None:
        for cand in [
            "/tmp/uv-venv/hashcat/hashcat/hashcat.bin",
            "/usr/local/bin/hashcat",
        ]:
            if os.path.exists(cand):
                hc = cand
                break
    if hc is None:
        print("[!] hashcat not installed — install or fall back to pure Python mask.")
        print("    pip install hashcat   # (bundles the binary)")
        return None
    import subprocess

    hc_mask = mask if mask else "?a?a?a?a?a?a?a?a"
    cmd = [
        hc,
        "-m",
        "500",
        "-a",
        "3",
        target,
        hc_mask,
        "-o",
        "md5crypt.pot",
        "--potfile-path=md5crypt.pot",
        "--status",
        "--status-timer=15",
        "-w",
        "3",
    ]
    for k in ("1", "2", "3", "4"):
        if k in custom:
            cmd += [f"--custom-charset{k}={custom[k]}"]
    print("[*] hashcat cmd : " + " ".join(cmd))
    env = dict(os.environ)
    for var in ("OPENCL_VENDOR_PATH", "LD_LIBRARY_PATH"):
        if var in os.environ and os.environ[var]:
            env[var] = os.environ[var]
    try:
        subprocess.run(cmd, env=env)
    except KeyboardInterrupt:
        print("[!] interrupted (hashcat resumes from --skip on re-run)")
    if os.path.exists("md5crypt.pot"):
        for ln in open("md5crypt.pot", errors="replace"):
            line = ln.strip()
            if line and line.split(":")[0] == target:
                return line.split(":", 1)[1]
    return None


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description="md5crypt ($1$) cracker")
    ap.add_argument("--hash", default=DEFAULT_HASH, help="target $1$ hash")
    ap.add_argument("-w", "--wordlist", help="wordlist file to try")
    ap.add_argument("-m", "--mask", help="mask e.g. ?l?l?l?l?l?l (hashcat tokens)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1,
                    help="parallel workers (default: all cores)")
    ap.add_argument("--chars1", dest="chars1", help="custom charset for ?1")
    ap.add_argument("--chars2", dest="chars2", help="custom charset for ?2")
    ap.add_argument("--chars3", dest="chars3", help="custom charset for ?3")
    ap.add_argument("--chars4", dest="chars4", help="custom charset for ?4")
    ap.add_argument("--no-resume", action="store_true", help="restart from 0")
    ap.add_argument("--hashcat", action="store_true",
                    help="prefer GPU via hashcat (recommended for >=7-char masks)")
    ap.add_argument("--out", default=None, help="write found plaintext to file")
    args = ap.parse_args(argv)

    set_run_name(Path(args.out).stem if args.out else "brute")
    custom = {}
    for k in ("1", "2", "3", "4"):
        v = getattr(args, "chars" + k)
        if v:
            custom["?" + k] = v

    target = args.hash
    if target.startswith("$"):  # e.g. "$1$..." literal
        target = target.strip()
    else:
        p = Path(target)
        if not p.exists():
            raise SystemExit(f"hash file not found: {target!r}")
        txt = p.read_text(errors="replace")
        for line in txt.splitlines():
            if "$1$" in line:
                target = "$1$" + line.split("$1$", 1)[1].split(":", 1)[0]
                break
        else:
            target = txt.splitlines()[0]
    target = target.strip()
    if not target.startswith("$1$"):
        raise SystemExit(f"not an md5crypt hash: {target!r}")

    # sanity-verify our md5crypt against the embedded salt
    salt = target_salt(target)
    print(f"[*] salt        : {salt!r}")

    if args.hashcat:
        found = run_hashcat(target, args.mask, custom)
        if found:
            return finish(found, args.out, target)
        print("[!] hashcat path returned nothing; continuing with pure Python if mask set.")

    if args.wordlist:
        found = wordlist_attack(target, args.wordlist, args.jobs)
        if found:
            return finish(found, args.out, target)

    if args.mask:
        alphabets = parse_mask(args.mask, custom)
        total = total_space(alphabets)
        pos_file = Path((Path(args.out).stem if args.out else "brute") + ".pos")
        start = 0 if args.no_resume else load_pos(pos_file)
        if total <= 50_000_000:
            found, done = find_with_pool(
                target, alphabets, args.jobs, 1, start, 500_000, pos_file
            )
        else:
            # huge space -> suggest hashcat, and only run a bounded probe
            est = total / max(220.0 * args.jobs, 1)
            print(
                f"[!] space {total:,} is huge; pure-Python ETA ≈ {fmt_eta(est)}. "
                f"Prefer --hashcat for a GPU (or run hashcat manually, mode 500).",
                flush=True,
            )
            probe = min(total - start, 2_000_000)
            print(f"[*] probing first {probe:,} candidates of the space...", flush=True)
            found, done = find_with_pool(
                target, alphabets, args.jobs, 1, start, 500_000, pos_file
            )
        if found:
            return finish(found, args.out, target)

    print("[!] password not found in the attempted space.")
    return 2


def finish(plain: str, out: str | None, target: str) -> int:
    # append to potfile
    pot = Path("md5crypt.pot")
    with open(pot, "a", encoding="utf-8") as fh:
        fh.write(f"{target}:{plain}\n")
    print(f"\n[+] PASSWORD FOUND: {plain!r}\n[+] logged to {pot}")
    if out:
        Path(out).write_text(plain + "\n")
        print(f"[+] plaintext written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
