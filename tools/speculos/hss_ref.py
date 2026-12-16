"""HSS / LMS verification (RFC 8554) for LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2."""
import hashlib

N, W, P, LS, H = 24, 2, 101, 6, 5
D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"


def h(*parts):
    return hashlib.sha256(b"".join(parts)).digest()[:N]


def u32(x):
    return x.to_bytes(4, "big")


def coef(s, i):
    return (s[i * W // 8] >> (8 - (W * (i % (8 // W)) + W))) & ((1 << W) - 1)


def cksm(Q):
    s = sum((1 << W) - 1 - coef(Q, i) for i in range(N * 8 // W))
    return (s << LS).to_bytes(2, "big")


def lmots_candidate(I, q, sig, msg):
    assert int.from_bytes(sig[:4], "big") == 0x06
    C, y = sig[4:4 + N], sig[4 + N:4 + N + P * N]
    Q = h(I, u32(q), D_MESG, C, msg)
    Qc = Q + cksm(Q)
    z = []
    for i in range(P):
        tmp = y[i * N:(i + 1) * N]
        for j in range(coef(Qc, i), (1 << W) - 1):
            tmp = h(I, u32(q), i.to_bytes(2, "big"), bytes([j]), tmp)
        z.append(tmp)
    return h(I, u32(q), D_PBLC, *z)


LMS_SIG_LEN = 4 + 4 + N + P * N + 4 + H * N


def lms_verify(pub, msg, sig):
    assert int.from_bytes(pub[:4], "big") == 0x0A and int.from_bytes(pub[4:8], "big") == 0x06
    I, T1 = pub[8:24], pub[24:48]
    q = int.from_bytes(sig[:4], "big")
    ots = sig[4:4 + 4 + N + P * N]
    rest = sig[4 + len(ots):]
    assert int.from_bytes(rest[:4], "big") == 0x0A
    path = rest[4:4 + H * N]
    Kc = lmots_candidate(I, q, ots, msg)
    node = (1 << H) + q
    tmp = h(I, u32(node), D_LEAF, Kc)
    for i in range(H):
        pi = path[i * N:(i + 1) * N]
        tmp = h(I, u32(node // 2), D_INTR, pi, tmp) if node % 2 else h(I, u32(node // 2), D_INTR, tmp, pi)
        node //= 2
    return tmp == T1


def verify(pk, msg, sig):
    """pk: u32(L=2) || LMS pub (48). sig: u32(Nspk=1) || LMS sig || LMS pub || LMS sig."""
    if int.from_bytes(pk[:4], "big") != 2 or int.from_bytes(sig[:4], "big") != 1:
        return False
    s0 = sig[4:4 + LMS_SIG_LEN]
    pub1 = sig[4 + LMS_SIG_LEN:4 + LMS_SIG_LEN + 48]
    s1 = sig[4 + LMS_SIG_LEN + 48:]
    return len(s1) == LMS_SIG_LEN and lms_verify(pk[4:], pub1, s0) and lms_verify(pub1, msg, s1)
