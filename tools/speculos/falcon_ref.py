"""Falcon (round 3) signature verification, straight from the specification:
c = HashToPoint(nonce || msg), s1 = c - s2 * h mod (q, x^n + 1), ||(s1, s2)||^2 <= beta^2."""
import hashlib

Q = 12289
BETA2 = {9: 34034726, 10: 70265242}


def hash_to_point(logn, nonce, msg):
    n = 1 << logn
    shake = hashlib.shake_256(nonce + msg)
    stream = shake.digest(8 * n)  # plenty: rejection rate ~6%
    out, i = [], 0
    while len(out) < n:
        t = (stream[i] << 8) | stream[i + 1]
        i += 2
        if t < 5 * Q:
            out.append(t % Q)
    return out


def negacyclic_mul(a, b, n):
    r = [0] * n
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            k = i + j
            if k < n:
                r[k] += ai * bj
            else:
                r[k - n] -= ai * bj
    return [x % Q for x in r]


def verify(logn, h, nonce, msg, s2):
    n = 1 << logn
    c = hash_to_point(logn, nonce, msg)
    s2h = negacyclic_mul([x % Q for x in s2], h, n)
    s1 = [(ci - x) % Q for ci, x in zip(c, s2h)]
    s1 = [x - Q if x > Q // 2 else x for x in s1]
    return sum(x * x for x in s1) + sum(x * x for x in s2) <= BETA2[logn]
