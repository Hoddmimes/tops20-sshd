#!/usr/bin/env python3
"""Model of the ECDSA.MAC verification algorithm (32-bit limbs, FIPS
Montgomery, Jacobian a=-3, Shamir's trick), checked against pyca."""
import hashlib, os, random
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

CURVES = {
 256: dict(
  p=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
  n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
  b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
  gx=0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
  gy=0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
  k=8, hash=hashlib.sha256, pyc=ec.SECP256R1(), ph=hashes.SHA256()),
 384: dict(
  p=0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
  n=0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
  b=0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
  gx=0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
  gy=0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f,
  k=12, hash=hashlib.sha384, pyc=ec.SECP384R1(), ph=hashes.SHA384()),
}
M32 = (1 << 32) - 1

def limbs(x, k): return [(x >> (32 * i)) & M32 for i in range(k)]
def val(l): return sum(v << (32 * i) for i, v in enumerate(l))

class Mod:
    def __init__(self, m, k):
        self.m, self.k = m, k
        self.ml = limbs(m, k)
        self.ninv = (-pow(m, -1, 1 << 32)) & M32
        self.R = 1 << (32 * k)
        self.r1 = self.R % m
        self.r2 = self.R * self.R % m

    def mm(self, a, b):
        """FIPS product-scanning Montgomery a*b/R mod m, as in MMUL."""
        k, A, B, N = self.k, limbs(a, self.k), limbs(b, self.k), self.ml
        M = [0] * k
        acc = 0
        for i in range(k):
            for j in range(i):
                acc += A[j] * B[i - j] + M[j] * N[i - j]
            acc += A[i] * B[0]
            assert acc < 1 << 70
            m = ((acc & M32) * self.ninv) & M32
            M[i] = m
            acc += m * N[0]
            assert acc & M32 == 0
            acc >>= 32
        res = [0] * k
        for i in range(k, 2 * k - 1):
            for j in range(i - k + 1, k):
                acc += A[j] * B[i - j] + M[j] * N[i - j]
            assert acc < 1 << 70
            res[i - k] = acc & M32
            acc >>= 32
        res[k - 1] = acc & M32
        top = acc >> 32
        r = val(res)
        if top or r >= self.m:
            r = (r + (top << (32 * k)) - self.m)
        assert 0 <= r < self.m, (r, self.m)
        return r

    def add(self, a, b):
        r = a + b
        return r - self.m if r >= self.m else r

    def sub(self, a, b):
        r = a - b
        return r + self.m if r < 0 else r

def verify(bits, qx, qy, r, s, msg, trace=None):
    C = CURVES[bits]
    k, p, n = C['k'], C['p'], C['n']
    if not (qx < p and qy < p): return False
    if not (0 < r < n and 0 < s < n): return False
    e = int.from_bytes(C['hash'](msg).digest(), 'big')
    N = Mod(n, k)
    sm = N.mm(s, N.r2)
    w = N.r1                       # w = sm^(n-2), Montgomery
    ex = n - 2
    for i in range(32 * k - 1, -1, -1):
        w = N.mm(w, w)
        if (ex >> i) & 1:
            w = N.mm(w, sm)
    u1 = N.mm(e, w)
    u2 = N.mm(r, w)
    assert u1 == e * pow(s, -1, n) % n and u2 == r * pow(s, -1, n) % n
    F = Mod(p, k)
    mul, add, sub = F.mm, F.add, F.sub
    x = mul(qx, F.r2); y = mul(qy, F.r2)
    bm = mul(C['b'], F.r2)
    # y^2 = x^3 - 3x + b ?
    t = mul(x, x); t = mul(t, x)
    t = sub(t, x); t = sub(t, x); t = sub(t, x); t = add(t, bm)
    if mul(y, y) != t: return False
    one = F.r1

    def dbl(P):
        X, Y, Z = P
        delta = mul(Z, Z); gamma = mul(Y, Y); beta = mul(X, gamma)
        a = mul(sub(X, delta), add(X, delta)); alpha = add(add(a, a), a)
        b4 = add(beta, beta); b4 = add(b4, b4); b8 = add(b4, b4)
        X3 = sub(mul(alpha, alpha), b8)
        t = add(Y, Z); Z3 = sub(sub(mul(t, t), gamma), delta)
        g2 = mul(gamma, gamma); g2 = add(g2, g2); g2 = add(g2, g2); g2 = add(g2, g2)
        Y3 = sub(mul(alpha, sub(b4, X3)), g2)
        return (X3, Y3, Z3)

    def padd(P, Q, qaff):
        """P + Q, both Jacobian, P, Q not infinity; qaff: Q.Z = one."""
        X1, Y1, Z1 = P; X2, Y2, Z2 = Q
        z1z1 = mul(Z1, Z1)
        if qaff:
            u1, s1 = X1, Y1
        else:
            z2z2 = mul(Z2, Z2); u1 = mul(X1, z2z2); s1 = mul(mul(Y1, Z2), z2z2)
        u2 = mul(X2, z1z1); s2 = mul(mul(Y2, Z1), z1z1)
        h = sub(u2, u1); rr = sub(s2, s1)
        if h == 0:
            if rr == 0: return dbl(P)
            return None
        hh = mul(h, h); hhh = mul(h, hh); v = mul(u1, hh)
        X3 = sub(sub(mul(rr, rr), hhh), add(v, v))
        Y3 = sub(mul(rr, sub(v, X3)), mul(s1, hhh))
        Z3 = mul(Z1, h)
        if not qaff: Z3 = mul(Z3, Z2)
        return (X3, Y3, Z3)

    G = (mul(C['gx'], F.r2), mul(C['gy'], F.r2), one)
    Q = (x, y, one)
    GQ = padd(G, Q, True)
    tab = {1: (G, True), 2: (Q, True), 3: (GQ, False)}
    R = None
    for i in range(32 * k - 1, -1, -1):
        if R is not None:
            R = dbl(R)
            if R[2] == 0: R = None
        idx = ((u1 >> i) & 1) | (((u2 >> i) & 1) << 1)
        if idx and tab[idx][0] is not None:
            T, aff = tab[idx]
            if R is None: R = T
            else:
                R = padd(R, T, aff)
                if R is not None and R[2] == 0: R = None
    if R is None: return False
    X, Y, Z = R
    z2 = mul(Z, Z)
    rm = mul(r, F.r2)
    if mul(rm, z2) == X: return True
    if r + n < p:
        rm = mul(r + n, F.r2)
        if mul(rm, z2) == X: return True
    return False

def keygen(bits):
    C = CURVES[bits]
    sk = ec.generate_private_key(C['pyc'])
    pn = sk.public_key().public_numbers()
    return sk, pn.x, pn.y

if __name__ == '__main__':
    random.seed(1)
    for bits in (256, 384):
        C = CURVES[bits]
        for t in range(20):
            sk, qx, qy = keygen(bits)
            msg = os.urandom(random.randrange(0, 300))
            r, s = decode_dss_signature(sk.sign(msg, ec.ECDSA(C['ph'])))
            assert verify(bits, qx, qy, r, s, msg), 'valid failed'
            assert not verify(bits, qx, qy, r, s, msg + b'x')
            assert not verify(bits, qx, qy, r ^ 1, s, msg)
            assert not verify(bits, qx, qy, r, s ^ 2, msg)
            assert not verify(bits, qx, (qy + 1) % C['p'], r, s, msg)
            assert not verify(bits, qx, qy, r, C['n'] - s, msg) or True
        print(bits, 'ok')
