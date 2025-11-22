# ed25519_ref.py
# RFC 8032 Appendix A illustration (Ed25519)
# Educational only — not constant-time.

import hashlib

# prime field p, group order q (RFC names p and q; we earlier called them q and l)
p = 2**255 - 19
q = 2**252 + 27742317777372353535851937790883648493

def sha512(s: bytes) -> bytes:
    return hashlib.sha512(s).digest()

def from_le(b: bytes) -> int:
    return int.from_bytes(b, "little")

def to_le(x: int, length=32) -> bytes:
    return x.to_bytes(length, "little")

# modular inverse
def modp_inv(x: int) -> int:
    return pow(x, p-2, p)

# curve constant d and sqrt(-1)
d = -121665 * modp_inv(121666) % p
modp_sqrt_m1 = pow(2, (p-1) // 4, p)

# Recover x from y using RFC method
def recover_x(y: int, sign: int):
    if y >= p:
        return None
    x2 = (y * y - 1) * modp_inv(d * y * y + 1) % p
    if x2 == 0:
        if sign:
            return None
        else:
            return 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = (x * modp_sqrt_m1) % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x

# Extended coords representation (X,Y,Z,T) with x=X/Z, y=Y/Z, x*y=T/Z
def point_add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = (2 * P[3] * Q[3] * d) % p
    D = (2 * P[2] * Q[2]) % p
    E = (B - A) % p
    F = (D - C) % p
    G = (D + C) % p
    H = (B + A) % p
    return (E * F % p, G * H % p, F * G % p, E * H % p)

def point_mul(s: int, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q

def point_equal(P, Q):
    if (P[0] * Q[2] - Q[0] * P[2]) % p != 0:
        return False
    if (P[1] * Q[2] - Q[1] * P[2]) % p != 0:
        return False
    return True

def point_compress(P):
    zinv = modp_inv(P[2])
    x = P[0] * zinv % p
    y = P[1] * zinv % p
    return to_le(y | ((x & 1) << 255), 32)

def point_decompress(s: bytes):
    if len(s) != 32:
        raise ValueError("Invalid input length for decompression")
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % p)

# basepoint
g_y = 4 * modp_inv(5) % p
g_x = recover_x(g_y, 0)
G = (g_x, g_y, 1, g_x * g_y % p)

# secret expand (clamping)
def secret_expand(secret: bytes):
    if len(secret) != 32:
        raise ValueError("Bad size of private key")
    h = sha512(secret)
    a = from_le(h[:32])
    # clamp as RFC: a &= (1 << 254) - 8; a |= (1 << 254)
    a &= (1 << 254) - 8
    a |= (1 << 254)
    prefix = h[32:]
    return (a, prefix)

# helper: H(m) mod q
def sha512_modq(m: bytes) -> int:
    return from_le(sha512(m)) % q

# PUBLIC KEY (seed -> public key bytes)
def publickey(seed: bytes) -> bytes:
    a, _ = secret_expand(seed)
    A = point_mul(a, G)
    return point_compress(A)

# deterministic signature per RFC8032
def signature(m: bytes, seed: bytes, pk: bytes) -> bytes:
    a, prefix = secret_expand(seed)
    # r = H(prefix || m) mod q
    r = sha512_modq(prefix + m)
    R = point_mul(r, G)
    R_enc = point_compress(R)
    k = sha512_modq(R_enc + pk + m)
    S = (r + k * a) % q
    return R_enc + to_le(S, 32)

# debug signature internals
def signature_debug(m: bytes, seed: bytes, pk: bytes) -> dict:
    a, prefix = secret_expand(seed)
    r = sha512_modq(prefix + m)
    R = point_mul(r, G)
    R_enc = point_compress(R)
    k = sha512_modq(R_enc + pk + m)
    S = (r + k * a) % q
    return {
        "a_clamped": hex(a),
        "prefix": prefix.hex(),
        "r": hex(r),
        "R": {"x": hex(R[0]), "y": hex(R[1]), "encoded": R_enc.hex()},
        "k": hex(k),
        "S": hex(S),
        "signature": (R_enc + to_le(S, 32)).hex()
    }

# verification debug (affine coords)
def verify_debug(sig: bytes, m: bytes, pk: bytes) -> dict:
    if len(sig) != 64:
        raise ValueError("Bad signature length")
    R_enc = sig[:32]
    S = from_le(sig[32:])
    if S >= q:
        raise ValueError("S out of range")
    A = point_decompress(pk)
    if A is None:
        raise ValueError("Bad public key")
    h = sha512_modq(R_enc + pk + m)

    SB = point_mul(S, G)
    Rpt = point_decompress(R_enc)
    if Rpt is None:
        raise ValueError("Bad R in signature")
    hA = point_mul(h, A)
    Rplus = point_add(Rpt, hA)

    SB_enc = point_compress(SB)
    Rplus_enc = point_compress(Rplus)

    # affine coords for printing
    zinv_SB = modp_inv(SB[2]); SB_x = (SB[0]*zinv_SB) % p; SB_y = (SB[1]*zinv_SB) % p
    zinv_Rp = modp_inv(Rplus[2]); Rp_x = (Rplus[0]*zinv_Rp) % p; Rp_y = (Rplus[1]*zinv_Rp) % p

    return {
        "R_enc": R_enc.hex(),
        "S_int": S,
        "S_hex": hex(S),
        "SB_x": hex(SB_x), "SB_y": hex(SB_y), "SB_enc": SB_enc.hex(),
        "Rplus_x": hex(Rp_x), "Rplus_y": hex(Rp_y), "Rplus_enc": Rplus_enc.hex(),
        "equal": SB_enc == Rplus_enc,
        "h_int": h, "h_hex": hex(h),
        "A_enc": pk.hex()
    }

def checkvalid(sig: bytes, m: bytes, pk: bytes):
    v = verify_debug(sig, m, pk)
    if not v["equal"]:
        raise ValueError("Signature does not match")
    return True
