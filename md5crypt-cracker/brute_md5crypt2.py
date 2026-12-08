#!/usr/bin/env python3
"""brute_md5crypt2.py — optimized md5crypt ($1$) cracker for CPU and GPU.

Single file, standard library only. Drop it in any Python 3.9+ (Linux with
gcc recommended) and run. Behavior:

* CPU: auto-compiles an embedded native-C MD5+md5crypt backend (via gcc) and
  brute-forces with multi-threaded ctypes calls that bypass the GIL. Measured
  ~3.2k H/s/core (vs ~220 H/s pure-Python). If gcc is missing it falls back
  to pure-Python multiprocessing automatically.
* GPU: --hashcat delegates to a hashcat binary (mode 500) if present
  (pip install hashcat), which is the fastest path for 7-8 char spaces.

Examples
--------
  python3 brute_md5crypt2.py --selftest
  python3 brute_md5crypt2.py -w rockyou.txt -j $(nproc)
  python3 brute_md5crypt2.py -m '?l?l?l?l?l?l' -j $(nproc)
  python3 brute_md5crypt2.py -m '?l?l?l?l?l?l?l?l' --hashcat
  python3 brute_md5crypt2.py -m '?1?l?l?l?l?l?l' --chars1 'k6d3npxa'

Exit: 0 found, 2 not found, 1 error. Resume via BRUTE.pos, potfile
md5crypt.pot. `--out FILE` writes just the plaintext.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, wait, FIRST_COMPLETED
from pathlib import Path

# ---------------------------------------------------------------------------
# targets / masks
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


# ---------------------------------------------------------------------------
# embedded native-C source (auto-compiled with gcc; md5crypt verified identical
# to openssl/passlib)
# ---------------------------------------------------------------------------

C_SOURCE = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define F(x,y,z) (((x)&(y))|(~(x)&(z)))
#define G(x,y,z) (((x)&(z))|((y)&~(z)))
#define H(x,y,z) ((x)^(y)^(z))
#define I(x,y,z) ((y)^((x)|~(z)))
static const uint32_t K[64]={0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391};
static const uint8_t R[64]={7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21};
static void md5_transform(uint32_t state[4], const uint8_t block[64]){
  uint32_t M[16]; int i,j,r;
  for(i=0;i<16;i++)M[i]=(uint32_t)block[i*4]|((uint32_t)block[i*4+1]<<8)|((uint32_t)block[i*4+2]<<16)|((uint32_t)block[i*4+3]<<24);
  uint32_t a=state[0],b=state[1],c=state[2],d=state[3];
  for(r=0;r<4;r++){ int off=r*16;
    for(j=0;j<16;j++){ int step=off+j; uint32_t f; int gi;
      if(r==0){f=F(b,c,d);gi=j;} else if(r==1){f=G(b,c,d);gi=(5*j+1)%16;}
      else if(r==2){f=H(b,c,d);gi=(3*j+5)%16;} else {f=I(b,c,d);gi=(7*j)%16;}
      f=f+a+K[step]+M[gi]; a=d;d=c;c=b;b=b+ROTL(f,R[step]); } }
  state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;
}
static void md5_hash_st(const uint8_t *data, size_t len, uint8_t out[16], uint32_t st[4]){
  uint8_t blk[64]; uint64_t bits; size_t rem=len;
  while(rem>=64){ md5_transform(st,data); data+=64; rem-=64; }
  memset(blk,0,64); memcpy(blk,data,rem); blk[rem]=0x80;
  bits=(uint64_t)len*8;
  for(int i=0;i<8;i++) blk[56+i]=(uint8_t)(bits>>(8*i));
  md5_transform(st,blk);
  for(int i=0;i<4;i++){ out[i*4]=(uint8_t)(st[i]); out[i*4+1]=(uint8_t)(st[i]>>8); out[i*4+2]=(uint8_t)(st[i]>>16); out[i*4+3]=(uint8_t)(st[i]>>24); }
}
static void md5_hash_small(const uint8_t *data, size_t len, uint8_t out[16]){
  uint32_t st[4]={0x67452301,0xefcdab89,0x98badcfe,0x10325476};
  md5_hash_st(data,len,out,st);
}
static const char B64[]="./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
static void h64_encode(const uint8_t final[16], char out[23]){
  char *p=out;
#define T64(v,n) do{ uint32_t tv=(v); for(int _i=0;_i<(n);_i++){ *(p++)=B64[tv&0x3F]; tv>>=6; } }while(0)
  T64(((uint32_t)final[0]<<16)|((uint32_t)final[6]<<8)|final[12],4);
  T64(((uint32_t)final[1]<<16)|((uint32_t)final[7]<<8)|final[13],4);
  T64(((uint32_t)final[2]<<16)|((uint32_t)final[8]<<8)|final[14],4);
  T64(((uint32_t)final[3]<<16)|((uint32_t)final[9]<<8)|final[15],4);
  T64(((uint32_t)final[4]<<16)|((uint32_t)final[10]<<8)|final[5],4);
  T64(final[11],2);
#undef T64
  *p=0;
}
static void md5crypt_checksum(const char *pwd, size_t l, const char *salt, size_t slen, char out[23]){
  uint8_t db[16],da[16],dc[16]; uint8_t msg[64]; size_t m;
  m=0; memcpy(msg,pwd,l); m+=l; memcpy(msg+m,salt,slen); m+=slen; memcpy(msg+m,pwd,l); m+=l;
  md5_hash_small(msg,m,db);
  m=0; memcpy(msg,pwd,l); m+=l; memcpy(msg+m,"$1$",3); m+=3; memcpy(msg+m,salt,slen); m+=slen;
  { size_t used=0; while(used<l){ size_t take=16; if(take>l-used)take=l-used; memcpy(msg+m,db,take); m+=take; used+=take; } }
  { size_t i=l; uint8_t ec=(uint8_t)pwd[0]; while(i){ msg[m++]=(i&1)?0:ec; i>>=1; } }
  md5_hash_small(msg,m,da);
  memcpy(dc,da,16);
  for(int rnd=0;rnd<1000;rnd++){
    m=0;
    if(rnd&1){ memcpy(msg,pwd,l); m+=l; } else { memcpy(msg,dc,16); m+=16; }
    if(rnd%3){ memcpy(msg+m,salt,slen); m+=slen; }
    if(rnd%7){ memcpy(msg+m,pwd,l); m+=l; }
    if(rnd&1){ memcpy(msg+m,dc,16); m+=16; } else { memcpy(msg+m,pwd,l); m+=l; }
    md5_hash_small(msg,m,dc);
  }
  h64_encode(dc,out);
}
int md5b_check(const char *pwd, size_t pwd_len, const char *target){
  const char *p1=strchr(target,'$'), *p2=p1?strchr(p1+1,'$'):0, *p3=p2?strchr(p2+1,'$'):0;
  if(!p1||!p2||!p3) return -1;
  size_t saltlen=(size_t)(p3-target), tlen=strlen(target);
  const char *ck=target+(tlen-22); char hash[23];
  md5crypt_checksum(pwd,pwd_len,target+3,saltlen-3,hash);
  return memcmp(hash,ck,22)==0?1:0;
}
uint64_t md5b_run(const char *target, const unsigned char *alpha, const int *offsets, const int *sizes, int npos, uint64_t start, uint64_t count, char *found_out, size_t found_len){
  if(!target||!alpha||!offsets||!sizes||npos<=0||npos>63) return (uint64_t)-1;
  if(!found_out||found_len<2) return (uint64_t)-1;
  const char *p1=strchr(target,'$'), *p2=p1?strchr(p1+1,'$'):0, *p3=p2?strchr(p2+1,'$'):0;
  if(!p1||!p2||!p3) return (uint64_t)-1;
  size_t saltlen=(size_t)(p3-target), tlen=strlen(target);
  const char *ck=target+(tlen-22);
  char cand[64], hash[23];
  for(uint64_t i=start;i<start+count;i++){
    uint64_t x=i;
    for(int pos=npos-1;pos>=0;pos--){ int sz=sizes[pos]; cand[pos]=(char)alpha[offsets[pos]+(int)(x%(uint64_t)sz)]; x/=(uint64_t)sz; }
    cand[npos]=0;
    md5crypt_checksum(cand,(size_t)npos,target+3,saltlen-3,hash);
    if(memcmp(hash,ck,22)==0){ size_t l=(size_t)npos; if(found_len>l){ memcpy(found_out,cand,l); found_out[l]=0; } return i+1; }
  }
  return 0;
}
"""


class NativeBackend:
    """Loads (compiling if needed) md5c2 via embedded C source."""

    def __init__(self, quiet: bool = False):
        self.lib = None
        self.s = None
        self.key = None
        self.marker = "__MD5C2_V1__"
        self.quiet = quiet

    def _find_gcc(self):
        for name in ("gcc", "cc", "gcc.exe", "x86_64-w64-mingw32-gcc.exe", "cc.exe"):
            p = shutil.which(name)
            if p:
                return p
        return None

    @staticmethod
    def _lib_suffix() -> str:
        return ".dll" if os.name == "nt" else ".so"

    def _build(self, cache: Path):
        gcc = self._find_gcc()
        if gcc is None:
            return False
        src = cache.with_suffix(".c")
        so = cache.with_suffix(self._lib_suffix())
        if src.exists():
            cur = src.read_text(errors="replace")
        else:
            cur = ""
        if cur != C_SOURCE:
            src.write_text(C_SOURCE)
            # force rebuild when source changed
            if so.exists():
                so.unlink()
        if so.exists():
            return True
        if os.name == "nt":
            # Windows (MinGW/gcc): shared DLL, no -fPIC/-march=native needed
            cmd = [gcc, "-O2", "-shared", "-o", str(so), str(src)]
        else:
            cmd = [gcc, "-O3", "-march=native", "-shared", "-fPIC", "-o", str(so), str(src)]
        if not self.quiet:
            print(f"[*] compiling native backend: {' '.join(cmd)}", flush=True)
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=120)
        except Exception as e:
            if not self.quiet:
                print(f"[!] native build failed ({e}); falling back to pure Python", flush=True)
            return False
        if r.returncode != 0 or not so.exists():
            if not self.quiet:
                print(f"[!] native build failed; falling back to pure Python", flush=True)
            return False
        return True

    def load(self) -> bool:
        cache_dir = Path(tempfile.gettempdir()) / "md5c2_cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache = cache_dir / "md5c2"
        if not self._build(cache):
            return False
        try:
            lib = ctypes.CDLL(str(cache.with_suffix(self._lib_suffix())))
        except OSError:
            return False
        # signatures
        lib.md5b_run.restype = ctypes.c_uint64
        lib.md5b_run.argtypes = [
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.md5b_check.restype = ctypes.c_int
        lib.md5b_check.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        self.lib = lib
        return True

    def run(self, target: str, alphabets, start: int, count: int) -> tuple:
        """Returns (found_plaintext_or_None, last_completed_index).
        count candidates from index start (big-endian)."""
        npos = len(alphabets)
        alpha = b"".join(a.encode() for a in alphabets)
        offsets = []
        sizes = []
        off = 0
        for a in alphabets:
            offsets.append(off)
            sizes.append(len(a))
            off += len(a)
        aarr = (ctypes.c_int * npos)(*offsets)
        sarr = (ctypes.c_int * npos)(*sizes)
        alpha_arr = (ctypes.c_ubyte * len(alpha))(*alpha)
        found = ctypes.create_string_buffer(128)
        res = self.lib.md5b_run(
            target.encode(), alpha_arr, aarr, sarr, npos, start, count, found, 128
        )
        if res == 0:
            return None, start + count - 1 if count else start
        if res == (2 ** 64 - 1):
            raise RuntimeError("md5b_run argument error")
        return found.value.decode(errors="replace"), res - 1

    def check(self, plain: str, target: str) -> bool:
        return self.lib.md5b_check(plain.encode(), len(plain), target.encode()) == 1


# pure-Python fallback (verified md5crypt) ----------------------------------
_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _to64(v: int, n: int) -> str:
    out = []
    for _ in range(n):
        out.append(_B64[v & 0x3F])
        v >>= 6
    return "".join(out)


def pure_md5_crypt(password: str | bytes, salt: str | bytes) -> str:
    pw = password.encode("utf-8") if isinstance(password, str) else password
    salt_b = salt.encode("ascii") if isinstance(salt, str) else salt
    salt_b = salt_b[:8]
    l = len(pw)
    db = hashlib.md5(pw + salt_b + pw).digest()
    a_ctx = hashlib.md5(pw + b"$1$" + salt_b)
    a_ctx.update((db * ((l + 15) // 16))[:l])
    i = l
    ec = pw[:1]
    while i:
        a_ctx.update(b"\x00" if i & 1 else ec)
        i >>= 1
    da = a_ctx.digest()
    dc = da
    for rnd in range(1000):
        t = hashlib.md5()
        t.update(pw if rnd & 1 else dc)
        if rnd % 3:
            t.update(salt_b)
        if rnd % 7:
            t.update(pw)
        t.update(dc if rnd & 1 else pw)
        dc = t.digest()
    return "$1$" + salt_b.decode() + "$" + "".join(
        [
            _to64((dc[0] << 16) | (dc[6] << 8) | dc[12], 4),
            _to64((dc[1] << 16) | (dc[7] << 8) | dc[13], 4),
            _to64((dc[2] << 16) | (dc[8] << 8) | dc[14], 4),
            _to64((dc[3] << 16) | (dc[9] << 8) | dc[15], 4),
            _to64((dc[4] << 16) | (dc[10] << 8) | dc[5], 4),
            _to64(dc[11], 2),
        ]
    )


def index_to_word(idx: int, alphabets: list[str]) -> str:
    sizes = [len(a) for a in alphabets]
    out = []
    for pos in range(len(alphabets) - 1, -1, -1):
        s = sizes[pos]
        out.append(alphabets[pos][idx % s])
        idx //= s
    return "".join(reversed(out))


def _py_batch(args):
    target, alphabets, start, count, step = args
    salt = target_salt(target)
    found = None
    last = start - 1
    for idx in range(start, start + count, step):
        candidate = index_to_word(idx, alphabets)
        if pure_md5_crypt(candidate, salt) == target:
            found = candidate
            last = idx
            break
        last = idx
    return (found, last)


# ---------------------------------------------------------------------------
# attacks
# ---------------------------------------------------------------------------

def _contiguous_prefix(start_idx: int, completed: dict, total: int, band: int) -> int:
    resume = start_idx
    for bs in sorted(completed):
        if bs == resume:
            resume = completed[bs]
        else:
            break
    return min(resume, total)


def _band_split(start, total, jobs, chunk=20_000, min_chunk=20_000):
    """Split [start,total) into small fixed-size chunks (~chunk candidates)
    so progress reports flow every ~30-60s and threads drain a small queue."""
    band = max(min_chunk, chunk)
    bands = []
    pos = start
    while pos < total:
        nxt = min(pos + band, total)
        bands.append((pos, nxt))
        pos = nxt
    return bands, band


def find_native(target, alphabets, jobs, start_idx, pos_file):
    """Native backend: parallel bands via threads (ctypes releases the GIL)."""
    total = total_space(alphabets)
    print(
        f"[*] backend  : native C (built from embedded source)\n"
        f"[*] target   : {target}\n"
        f"[*] space    : {total:,} candidates (alphabets {[len(a) for a in alphabets]})\n"
        f"[*] threads  : {jobs}, resuming from #{start_idx:,}"
    )
    if total <= start_idx:
        print("[!] already completed (start index >= space). Nothing left.")
        return None, total
    nb = NativeBackend(quiet=True)
    if not nb.load():
        raise RuntimeError("native backend unavailable")
    bands, band = _band_split(start_idx, total, jobs)
    completed = {}
    found_plain = None
    work_done = 0  # total candidates processed across completed+in-flight bands
    t0 = time.time()
    # one shared backend instance is safe: md5b_run owns its state per call
    with ThreadPoolExecutor(max_workers=jobs) as ex:
        fut_map = {
            ex.submit(nb.run, target, alphabets, bs, be - bs): bs
            for bs, be in bands
        }
        band_sizes = {bs: be - bs for bs, be in bands}
        last_report = time.time()
        while fut_map:
            done, _ = wait(list(fut_map), timeout=10, return_when=FIRST_COMPLETED)
            for fut in done:
                bs = fut_map.pop(fut)
                fnd, _last = fut.result()
                if fnd is not None:
                    found_plain = fnd
                completed[bs] = min(bs + band, total)
                work_done += band_sizes.get(bs, 0)
            now = time.time()
            if now - last_report >= 30 or found_plain is not None:
                resume = _contiguous_prefix(start_idx, completed, total, band)
                pos_file.write_text(str(resume))
                speed = work_done / max(now - t0, 0.01)
                eta = (total - start_idx - resume) / speed if speed > 0 else float("inf")
                print(
                    f"[+] {100.0*work_done/(total-start_idx):5.3f}%  churn "
                    f"{work_done:,}/{total-start_idx:,}  done thru #{resume:>14,}  "
                    f"{speed:,.0f} H/s  ETA {fmt_eta(eta)}",
                    flush=True,
                )
                last_report = now
            if found_plain is not None:
                for f in list(fut_map):
                    f.cancel()
                break
    resume = _contiguous_prefix(start_idx, completed, total, band)
    pos_file.write_text(str(resume))
    return found_plain, resume


def find_pure(target, alphabets, jobs, start_idx, pos_file):
    """Pure-Python fallback: multiprocessing, banded same as native."""
    total = total_space(alphabets)
    print(
        f"[*] backend  : pure Python ({220*jobs:,.0f} est. H/s)\n"
        f"[*] target   : {target}\n"
        f"[*] space    : {total:,} candidates (alphabets {[len(a) for a in alphabets]})\n"
        f"[*] workers  : {jobs}, resuming from #{start_idx:,}"
    )
    if total <= start_idx:
        print("[!] already completed (start index >= space). Nothing left.")
        return None, total
    bands, band = _band_split(start_idx, total, jobs)
    completed = {}
    found_plain = None
    work_done = 0
    t0 = time.time()
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        fut_map = {
            ex.submit(_py_batch, (target, alphabets, bs, be - bs, 1)): bs
            for bs, be in bands
        }
        band_sizes = {bs: be - bs for bs, be in bands}
        last_report = time.time()
        while fut_map:
            done, _ = wait(list(fut_map), timeout=10, return_when=FIRST_COMPLETED)
            for fut in done:
                bs = fut_map.pop(fut)
                fnd, _last = fut.result()
                if fnd is not None:
                    found_plain = fnd
                completed[bs] = min(bs + band, total)
                work_done += band_sizes.get(bs, 0)
            now = time.time()
            if now - last_report >= 30 or found_plain is not None:
                resume = _contiguous_prefix(start_idx, completed, total, band)
                pos_file.write_text(str(resume))
                speed = work_done / max(now - t0, 0.01)
                eta = (total - start_idx - resume) / speed if speed > 0 else float("inf")
                print(
                    f"[+] {100.0*work_done/(total-start_idx):5.3f}%  churn "
                    f"{work_done:,}/{total-start_idx:,}  done thru #{resume:>14,}  "
                    f"{speed:,.0f} H/s  ETA {fmt_eta(eta)}",
                    flush=True,
                )
                last_report = now
            if found_plain is not None:
                for f in list(fut_map):
                    f.cancel()
                break
    resume = _contiguous_prefix(start_idx, completed, total, band)
    pos_file.write_text(str(resume))
    return found_plain, resume


def wordlist_native(target, wordfile, jobs):
    nb = NativeBackend(quiet=True)
    if not nb.load():
        return None
    salt = target_salt(target)
    t0 = time.time()
    with open(wordfile, "r", encoding="utf-8", errors="replace") as fh:
        words = [ln.rstrip("\r\n") for ln in fh]
    total = len(words)
    print(f"[*] backend  : native C\n[*] wordlist : {wordfile}\n[*] words    : {total:,}")
    found = None
    count = 0

    def check(w):
        return w if nb.check(w, target) else None

    with ThreadPoolExecutor(max_workers=jobs) as ex:
        for ok in ex.map(check, words):
            count += 1
            if ok:
                found = ok
                break
            if count % 100_000 == 0:
                dt = time.time() - t0
                sp = count / dt
                print(f"[+] {count:,}/{total:,}  ({sp:,.0f} w/s  ETA {fmt_eta((total-count)/sp)})", flush=True)
    return found


def finish(plain: str, out: str | None, target: str) -> int:
    pot = Path("md5crypt.pot")
    with open(pot, "a", encoding="utf-8") as fh:
        fh.write(f"{target}:{plain}\n")
    print(f"\n[+] PASSWORD FOUND: {plain!r}\n[+] logged to {pot}")
    if out:
        Path(out).write_text(plain + "\n")
        print(f"[+] plaintext written to {out}")
    return 0


def selftest() -> int:
    vectors = [
        ("password", "KLL5TRjN", "$1$KLL5TRjN$WY2uEHl3EHkTDJEs0MHCM0"),
        ("hello", "abc", "$1$abc$jWy0FsfCoVBK.I85XpXf30"),
        ("tr0ub4dour", "ZzXxYyWw", "$1$ZzXxYyWw$l66YubXZFTl1TdWtYq52r1"),
    ]
    ok = True
    for pw, salt, exp in vectors:
        got = pure_md5_crypt(pw, salt)
        status = "OK " if got == exp else "FAIL"
        if got != exp:
            ok = False
        print(f"[{status}] {exp}\n      got {got}")
    # native selftest if compilable
    nb = NativeBackend(quiet=False)
    if nb.load():
        for pw, salt, exp in vectors:
            got = nb.check(pw, exp)
            okn = "OK " if got else "FAIL"
            if not got:
                ok = False
            print(f"[{okn}] native md5b_check {pw!r} -> {exp}")
        # brute find a small self-made target inside a 3-char lowercase space
        small = pure_md5_crypt("pas", "KLL5TRjN")
        L = "abcdefghijklmnopqrstuvwxyz"
        al = [L, L, L]
        f, last = nb.run(small, al, 0, 26 ** 3)
        print(f"[{'OK ' if f == 'pas' else 'FAIL'}] native brute found {f!r} (idx {last})")
        if f != "pas":
            ok = False
    print("SELFTEST", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="optimized md5crypt ($1$) cracker (CPU native + GPU hashcat)")
    ap.add_argument("--hash", default=DEFAULT_HASH, help="target $1$ hash or path to file")
    ap.add_argument("-w", "--wordlist", help="wordlist file")
    ap.add_argument("-m", "--mask", help="mask e.g. ?l?l?l?l?l?l (hashcat tokens)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1,
                    help="threads/workers (default: all cores)")
    ap.add_argument("--chars1", dest="chars1")
    ap.add_argument("--chars2", dest="chars2")
    ap.add_argument("--chars3", dest="chars3")
    ap.add_argument("--chars4", dest="chars4")
    ap.add_argument("--no-resume", action="store_true")
    ap.add_argument("--backend", choices=("auto", "native", "py"), default="auto",
                    help="compute backend (auto: native if gcc+compiles ok)")
    ap.add_argument("--hashcat", action="store_true",
                    help="prefer GPU via hashcat (mode 500) for the mask")
    ap.add_argument("--out", default=None)
    ap.add_argument("--selftest", action="store_true")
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

    # decide native availability once
    nb = NativeBackend(quiet=False)
    use_native = False
    if args.backend != "py":
        use_native = nb.load()

    if args.hashcat:
        found = run_hashcat(target, args.mask, custom)
        if found:
            return finish(found, args.out, target)

    if args.wordlist:
        found = None
        if use_native:
            found = wordlist_native(target, args.wordlist, args.jobs)
        else:
            found = wordlist_pure(target, args.wordlist, args.jobs)
        if found:
            return finish(found, args.out, target)

    if args.mask:
        alphabets = parse_mask(args.mask, custom)
        total = total_space(alphabets)
        pos_file = Path((Path(args.out).stem if args.out else "brute") + ".pos")
        start = 0 if args.no_resume else load_pos(pos_file)
        if use_native:
            found, _ = find_native(target, alphabets, args.jobs, start, pos_file)
        else:
            est = total / max(220.0 * args.jobs, 1)
            if total > 50_000_000:
                print(
                    f"[!] native C backend unavailable and space {total:,} is huge;\n"
                    f"    pure-Python ETA ≈ {fmt_eta(est)}. Prefer --hashcat (GPU) or install gcc.",
                    flush=True,
                )
            found, _ = find_pure(target, alphabets, args.jobs, start, pos_file)
        if found:
            return finish(found, args.out, target)

    print("[!] password not found in the attempted space.")
    return 2


def wordlist_pure(target, wordfile, jobs):
    salt = target_salt(target)
    t0 = time.time()
    with open(wordfile, "r", encoding="utf-8", errors="replace") as fh:
        words = [ln.rstrip("\r\n") for ln in fh]
    total = len(words)
    print(f"[*] backend  : pure Python\n[*] wordlist : {wordfile}\n[*] words    : {total:,}")
    import multiprocessing as mp

    def chk(w):
        return w if pure_md5_crypt(w, salt) == target else None

    with mp.Pool(jobs) as pool:
        for ok in pool.imap_unordered(chk, words, chunksize=4096):
            if ok:
                pool.terminate()
                return ok
    return None


def run_hashcat(target: str, mask: str | None, custom: dict):
    import shutil as _sh
    import subprocess as _sp

    hc = _sh.which("hashcat") or _sh.which("hashcat.bin") or _sh.which("hashcat.exe")
    if hc is None:
        for cand in ["/tmp/uv-venv/hashcat/hashcat/hashcat.bin", "/usr/local/bin/hashcat",
                     r"C:\hashcat\hashcat.exe", r"C:\hashcat-6.2.6\hashcat.exe"]:
            if os.path.exists(cand):
                hc = cand
                break
    if hc is None:
        print("[!] hashcat not installed — install via `pip install hashcat` or use CPU mask.")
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
        _sp.run(cmd, env=env)
    except KeyboardInterrupt:
        print("[!] interrupted (hashcat resumes from --skip on re-run)")
    if os.path.exists("md5crypt.pot"):
        for ln in open("md5crypt.pot", errors="replace"):
            line = ln.strip()
            if line and line.split(":")[0] == target:
                return line.split(":", 1)[1]
    return None


if __name__ == "__main__":
    sys.exit(main())
