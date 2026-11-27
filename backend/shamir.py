"""
Shamir's Secret Sharing (k-of-n) implemented from scratch for learning purposes.

Math: pick a random polynomial of degree k-1 over a prime field GF(p):
    f(x) = S + a1*x + a2*x^2 + ... + a(k-1)*x^(k-1)   (mod p)
Share i is the point (i, f(i)). Any k points determine the polynomial
(Lagrange interpolation) and f(0) = S is the secret.
With fewer than k points, every possible secret is equally likely, so
nothing is learned (information-theoretic security).

p = 2^521 - 1 is a Mersenne prime, larger than any 256-bit AES key.
NOTE: for production use an audited library (e.g. Trezor shamir-mnemonic /
SLIP-0039). This module is for the course demonstration.
"""
import hashlib
import secrets

PRIME = 2 ** 521 - 1          # field modulus (prime)
SECRET_BYTES = 32             # 256-bit master key
VALUE_HEX_LEN = 132           # 521 bits -> 66 bytes -> 132 hex characters


class ShamirError(Exception):
    """Raised for any invalid share / parameter problem."""


def _eval_poly(coeffs, x):
    """Evaluate polynomial (coeffs[0] + coeffs[1]*x + ...) mod PRIME via Horner."""
    result = 0
    for c in reversed(coeffs):
        result = (result * x + c) % PRIME
    return result


def split_secret(secret: bytes, threshold: int = 3, shares: int = 5):
    """Split `secret` into `shares` points; any `threshold` of them recover it."""
    if len(secret) != SECRET_BYTES:
        raise ShamirError(f"Secret must be exactly {SECRET_BYTES} bytes")
    if not (2 <= threshold <= shares <= 255):
        raise ShamirError("Need 2 <= threshold <= shares <= 255")
    s = int.from_bytes(secret, "big")
    # random coefficients from a cryptographically secure source
    coeffs = [s] + [secrets.randbelow(PRIME) for _ in range(threshold - 1)]
    return [(x, _eval_poly(coeffs, x)) for x in range(1, shares + 1)]


def recover_secret(points):
    """Lagrange interpolation at x=0 using the supplied (x, y) points."""
    xs = [x for x, _ in points]
    if len(set(xs)) != len(xs):
        raise ShamirError("Duplicate share indices")
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _) in enumerate(points):
            if i != j:
                num = (num * (-xj)) % PRIME
                den = (den * (xi - xj)) % PRIME
        total = (total + yi * num * pow(den, -1, PRIME)) % PRIME
    if total >> (8 * SECRET_BYTES):
        # a correct reconstruction always fits in 256 bits
        raise ShamirError("Reconstruction failed (shares inconsistent)")
    return total.to_bytes(SECRET_BYTES, "big")


# ---------- share text format:  <index>-<value hex>-<checksum> ----------
def _checksum(index: int, value: int) -> str:
    data = f"{index}:{value:0{VALUE_HEX_LEN}x}".encode()
    return hashlib.sha256(data).hexdigest()[:8]


def encode_share(point) -> str:
    x, y = point
    return f"{x}-{y:0{VALUE_HEX_LEN}x}-{_checksum(x, y)}"


def decode_share(text: str):
    """Parse and validate a share string. Detects typos/tampering via checksum."""
    try:
        idx_s, val_s, chk = text.strip().split("-")
        idx = int(idx_s)
        val = int(val_s, 16)
    except (ValueError, AttributeError):
        raise ShamirError("Malformed share")
    if len(val_s) != VALUE_HEX_LEN or not (1 <= idx <= 255) or val >= PRIME:
        raise ShamirError("Malformed share")
    if not secrets.compare_digest(chk, _checksum(idx, val)):
        raise ShamirError("Share checksum mismatch (corrupted or tampered)")
    return idx, val


def split_to_strings(secret: bytes, threshold=3, shares=5):
    return [encode_share(p) for p in split_secret(secret, threshold, shares)]


def recover_from_strings(share_strings, threshold=3):
    if len(share_strings) < threshold:
        raise ShamirError(f"Need at least {threshold} shares, got {len(share_strings)}")
    points = [decode_share(s) for s in share_strings]
    return recover_secret(points)
