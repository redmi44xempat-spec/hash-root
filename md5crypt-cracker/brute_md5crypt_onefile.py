#!/usr/bin/env python3
"""brute_md5crypt_onefile.py — single-file md5crypt ($1$) cracker.

Combines the verified md5crypt implementation + wordlist/mask attacker in ONE
file so you can drop it straight into a marimo/moLab notebook or any Python
3.9+ environment. For heavy 8-char masks the script prints the hashcat
command to run on a GPU (mode 500) — see the README notes in brute_md5crypt.py.

Quick start (CLI):
    python3 brute_md5crypt_onefile.py -w rockyou.txt
    python3 brute_md5crypt_onefile.py -m '?l?l?l?l?l?l?l?l' -j 8
    python3 brute_md5crypt_onefile.py --hashcat -m '?l?l?l?l?l?l?l?l'

Standalone check:
    python3 brute_md5crypt_onefile.py --selftest
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, wait, FIRST_COMPLETED
from pathlib import Path

# ---------------------------------------------------------------------------
# md5crypt implementation (verified vs openssl / passlib)
# ---------------------------------------------------------------------------

_H64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_BNULL = b"\x00"
_MAGIC = b"$1$"


def _repeat_string(source: bytes, size: int) -> bytes:
    if size <= 0:
        return b""
    reps = (size + len(source) - 1) // len(source)
    return (source * reps)[:size]


def _to64(v: int, n: int) -> str:
    out = []
    for _ in range(n):
        out.append(_H64[v & 0x3F])
        v >>= 6
    return "".join(out)


def _h64_encode(digest: bytes) -> str:
    b = digest
    return "".join(
        [
            _to64((b[0] << 16) | (b[6] << 8) | b[12], 4),
            _to64((b[1] << 16) | (b[7] << 8) | b[13], 4),
            _to64((b[2] << 16) | (b[8] << 8) | b[14], 4),
            _to64((b[3] << 16) | (b[9] << 8) | b[15], 4),
            _to64((b[4] << 16) | (b[10] << 8) | b[5], 4),
            _to64(b[11], 2),
        ]
    )


def md5_crypt(password: str | bytes, salt: str | bytes) -> str:
    """md5crypt ($1$) hash of password+salt (salt <= 8 chars)."""
    pwd = password.encode("utf-8") if isinstance(password, str) else password
    salt_b = salt.encode("ascii") if isinstance(salt, str) else salt
    salt_b = salt_b[:8]
    pwd_len = len(pwd)

    db = hashlib.md5(pwd + salt_b + pwd).digest()
    a_ctx = hashlib.md5(pwd + _MAGIC + salt_b)
    a_ctx.update(_repeat_string(db, pwd_len))
    i = pwd_len
    evenchar = pwd[:1]
    while i:
        a_ctx.update(_BNULL if i & 1 else evenchar)
        i >>= 1
    da = a_ctx.digest()

    dc = da
    for rnd in range(1000):
        temp = hashlib.md5()
        temp.update(pwd if rnd & 1 else dc)
        if rnd % 3:
            temp.update(salt_b)
        if rnd % 7:
            temp.update(pwd)
        temp.update(dc if rnd & 1 else pwd)
        dc = temp.digest()

    return "$1$" + salt_b.decode("ascii") + "$" + _h64_encode(dc)


# ---------------------------------------------------------------------------
# target / mask helpers
# ---------------------------------------------------------------------------

DEFAULT_HASH = "$1$KLL5TRjN$AZbUdF6xQFB9AhRG7vB3B."  # WMC181 CMCC root
CHARSETS = {
    "?l": "abcdefghijklmnopqrstuvwxyz",
    "?u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "?d": "0123456789",
    "?s": " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
    "?a": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
}


def target_salt(target: str) -> str:
    return target.split("$")[2]


def parse_mask(mask: str, custom: dict) -> list[str]:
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
            sets.append(ch)
            i += 1
    return sets


def index_to_word(idx: int, alphabets: list[str]) -> str:
    sizes = [len(a) for a in alphabets]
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


def load_pos(pos_file: Path) -> int:
    if pos_file.exists():
        try:
            return int(pos_file.read_text().strip())
        except ValueError:
            pass
    return 0


def _contiguous_prefix(start_idx: int, completed: dict, total: int, band: int) -> int:
    resume = start_idx
    for bs in sorted(completed):
        if bs == resume:
            resume = completed[bs]
        else:
            break
    return min(resume, total)


# ---------------------------------------------------------------------------
# workers
# ---------------------------------------------------------------------------

def _worker_batch(args):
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


def _check_word(args):
    w, target, salt = args
    if md5_crypt(w, salt) == target:
        return w
    return None


# ---------------------------------------------------------------------------
# attacks
# ---------------------------------------------------------------------------

def find_with_pool(
    target: str, alphabets: list[str], workers: int, start_idx: int, pos_file: Path
):
    total = total_space(alphabets)
    print(
        f"[*] target : {target}\n"
        f"[*] space  : {total:,} candidates (alphabets {[len(a) for a in alphabets]})\n"
        f"[*] workers: {workers}, resuming from #{start_idx:,}"
    )
    if total <= start_idx:
        print("[!] already completed (start index >= space). Nothing left.")
        return None, total
    rem = total - start_idx
    band = (rem + workers - 1) // workers
    bands = []
    for b in range(workers):
        b_start = start_idx + b * band
        b_end = min(b_start + band, total)
        if b_end > b_start:
            bands.append((b_start, b_end))
    completed = {}
    found_plain = None
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=workers) as ex:
        fut_to_band = {
            ex.submit(_worker_batch, (target, alphabets, s, e - s, 1)): (s, e)
            for s, e in bands
        }
        last_report = time.time()
        while fut_to_band:
            done, _ = wait(list(fut_to_band), return_when=FIRST_COMPLETED)
            for fut in done:
                band_start = fut_to_band.pop(fut)[0]
                fnd, _last = fut.result()
                if fnd is not None:
                    found_plain = fnd
                completed[band_start] = min(band_start + band, total)
            now = time.time()
            if now - last_report >= 30 or found_plain is not None:
                resume = _contiguous_prefix(start_idx, completed, total, band)
                pos_file.write_text(str(resume))
                speed = (resume - start_idx) / max(now - t0, 0.01)
                eta = (total - resume) / speed if speed > 0 else float("inf")
                print(
                    f"[+] {100.0*resume/total:6.4f}%  done thru #{resume:>15,} / {total:,}  "
                    f"{speed:,.0f} H/s  ETA {fmt_eta(eta)}",
                    flush=True,
                )
                last_report = now
            if found_plain is not None:
                for f in list(fut_to_band):
                    f.cancel()
                break
    resume = _contiguous_prefix(start_idx, completed, total, band)
    pos_file.write_text(str(resume))
    return found_plain, resume


def wordlist_attack(target: str, wordfile: str, workers: int):
    salt = target_salt(target)
    t0 = time.time()
    count = 0
    found = None
    print(f"[*] wordlist: {wordfile}")
    with open(wordfile, "r", encoding="utf-8", errors="replace") as fh:
        words = [ln.rstrip("\r\n") for ln in fh]
    total = len(words)
    print(f"[*] words   : {total:,}")
    import multiprocessing as mp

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
                sp = count / dt
                print(f"[+] {count:,}/{total:,}  ({sp:,.0f} w/s  ETA {fmt_eta((total-count)/sp)})", flush=True)
    return found


def run_hashcat(target: str, mask: str | None, custom: dict):
    import shutil, subprocess

    hc = shutil.which("hashcat") or shutil.which("hashcat.bin")
    if hc is None:
        for cand in ["/tmp/uv-venv/hashcat/hashcat/hashcat.bin", "/usr/local/bin/hashcat"]:
            if os.path.exists(cand):
                hc = cand
                break
    if hc is None:
        print("[!] hashcat not installed — install via `pip install hashcat` or use pure Python mask.")
        return None
    hc_mask = mask if mask else "?a?a?a?a?a?a?a?a"
    cmd = [
        hc, "-m", "500", "-a", "3", target, hc_mask,
        "-o", "md5crypt.pot", "--potfile-path=md5crypt.pot",
        "--status", "--status-timer=15", "-w", "3",
    ]
    for k in ("1", "2", "3", "4"):
        if k in custom:
            cmd += [f"--custom-charset{k}={custom[k]}"]
    print("[*] hashcat cmd: " + " ".join(cmd))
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


def finish(plain: str, out: str | None, target: str) -> int:
    pot = Path("md5crypt.pot")
    with open(pot, "a", encoding="utf-8") as fh:
        fh.write(f"{target}:{plain}\n")
    print(f"\n[+] PASSWORD FOUND: {plain!r}\n[+] logged to {pot}")
    if out:
        Path(out).write_text(plain + "\n")
        print(f"[+] plaintext written to {out}")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def selftest():
    vectors = [
        ("password", "KLL5TRjN", "$1$KLL5TRjN$WY2uEHl3EHkTDJEs0MHCM0"),
        ("hello", "abc", "$1$abc$jWy0FsfCoVBK.I85XpXf30"),
        ("tr0ub4dour", "ZzXxYyWw", "$1$ZzXxYyWw$l66YubXZFTl1TdWtYq52r1"),
    ]
    ok = True
    for pw, salt, exp in vectors:
        got = md5_crypt(pw, salt)
        status = "OK " if got == exp else "FAIL"
        if got != exp:
            ok = False
        print(f"[{status}] {exp}\n      got {got}")
    print("SELFTEST", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="single-file md5crypt ($1$) cracker")
    ap.add_argument("--hash", default=DEFAULT_HASH, help="target $1$ hash or path to file")
    ap.add_argument("-w", "--wordlist", help="wordlist file")
    ap.add_argument("-m", "--mask", help="mask e.g. ?l?l?l?l?l?d (hashcat tokens)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--chars1", dest="chars1")
    ap.add_argument("--chars2", dest="chars2")
    ap.add_argument("--chars3", dest="chars3")
    ap.add_argument("--chars4", dest="chars4")
    ap.add_argument("--no-resume", action="store_true")
    ap.add_argument("--hashcat", action="store_true")
    ap.add_argument("--out", default=None)
    ap.add_argument("--selftest", action="store_true", help="verify md5crypt vs known vectors")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    custom = {}
    for k in ("1", "2", "3", "4"):
        v = getattr(args, "chars" + k)
        if v:
            custom["?" + k] = v

    target = args.hash.strip()
    if not target.startswith("$"):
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
    print(f"[*] salt  : {target_salt(target)!r}")

    if args.hashcat:
        found = run_hashcat(target, args.mask, custom)
        if found:
            return finish(found, args.out, target)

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
            found, _ = find_with_pool(target, alphabets, args.jobs, start, pos_file)
        else:
            est = total / max(220.0 * args.jobs, 1)
            print(
                f"[!] space {total:,} is huge; pure-Python ETA ≈ {fmt_eta(est)}. "
                f"Prefer --hashcat (GPU) or run hashcat manually (mode 500).",
                flush=True,
            )
            probe = min(total - start, 2_000_000)
            print(f"[*] probing first {probe:,} candidates...", flush=True)
            found, _ = find_with_pool(target, alphabets, args.jobs, start, pos_file)
        if found:
            return finish(found, args.out, target)

    print("[!] password not found in the attempted space.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
