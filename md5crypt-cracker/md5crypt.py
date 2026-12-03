"""Pure-Python MD5-crypt ($1$) implementation.

Byte-for-byte equivalent to openssl passwd -1 / glibc crypt and the target
hash format from WMC181's /etc/passwd (standard md5crypt, 22-char checksum).
Follows the canonical md5-crypt algorithm (as in passlib/busybox). Standard
library only (hashlib).
"""

import hashlib

_H64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_BNULL = b"\x00"
_MAGIC = b"$1$"
# byte permutation applied to final digest before h64 encoding
_TRANSPOSE = (12, 6, 0, 13, 7, 1, 14, 8, 2, 15, 9, 3, 5, 10, 4, 11)


def _repeat_string(source: bytes, size: int) -> bytes:
    """Repeatedly concatenate `source` until at least `size` bytes, then cut."""
    if size <= 0:
        return b""
    reps = (size + len(source) - 1) // len(source)
    return (source * reps)[:size]


def _to64(v: int, n: int) -> str:
    """Emit n chars, taking LOW 6 bits of v each time (md5crypt-style)."""
    out = []
    for _ in range(n):
        out.append(_H64[v & 0x3F])
        v >>= 6
    return "".join(out)


def _h64_encode_transposed(digest: bytes) -> str:
    """Canonical md5crypt h64 encoding: 16 bytes -> 22 chars (low bits first)."""
    b = digest
    return "".join([
        _to64((b[0] << 16) | (b[6] << 8) | b[12], 4),
        _to64((b[1] << 16) | (b[7] << 8) | b[13], 4),
        _to64((b[2] << 16) | (b[8] << 8) | b[14], 4),
        _to64((b[3] << 16) | (b[9] << 8) | b[15], 4),
        _to64((b[4] << 16) | (b[10] << 8) | b[5], 4),
        _to64(b[11], 2),
    ])


def md5_crypt(password: str | bytes, salt: str | bytes) -> str:
    """Return the md5crypt ($1$) hash string for `password` with `salt` (<=8)."""
    pwd = password.encode("utf-8") if isinstance(password, str) else password
    salt_b = salt.encode("ascii") if isinstance(salt, str) else salt
    salt_b = salt_b[:8]
    pwd_len = len(pwd)

    # alternate digest: md5(pwd + salt + pwd)
    db = hashlib.md5(pwd + salt_b + pwd).digest()

    # A ctx: md5(pwd + magic + salt), then pwd_len bytes of (db repeated)
    a_ctx = hashlib.md5(pwd + _MAGIC + salt_b)
    a_ctx.update(_repeat_string(db, pwd_len))

    # the "weird" bit loop: for each set/clear bit of length,
    # append \0 or the first password byte
    i = pwd_len
    evenchar = pwd[:1]
    while i:
        a_ctx.update(_BNULL if i & 1 else evenchar)
        i >>= 1

    da = a_ctx.digest()

    # digest C: 1000 rounds combining A, salt, pwd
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

    return "$1$" + salt_b.decode("ascii") + "$" + _h64_encode_transposed(dc)


if __name__ == "__main__":
    import sys

    pw, salt = ("password", "KLL5TRjN") if len(sys.argv) < 3 else (sys.argv[1], sys.argv[2])
    print(md5_crypt(pw, salt))
