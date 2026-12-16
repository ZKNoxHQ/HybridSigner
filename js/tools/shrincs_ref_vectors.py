"""SHRINCS vectors from the reference implementation (SHRINCS/shrincs-bip at
commit 0870b89, v0.2.0, the one ledger-shrincs and ethshrincs follow).

  git clone https://github.com/SHRINCS/shrincs-bip && git -C shrincs-bip checkout 0870b89
  python3 -I tools/shrincs_ref_vectors.py shrincs-bip > test/fixtures/shrincs_reference.json
"""
import hashlib, json, sys

sys.path.insert(0, sys.argv[1])
from impl import shrincs as S  # noqa: E402


def b(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"HybridSigner/test/{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


cases = []
for shape, depth in ((0, 4), (1, 3)):
    seed = b(f"shrincs-seed-{shape}-{depth}", 48)
    sk, pk = S.shrincs_keygen(seed, bytes([shape, depth]))
    msg = b("shrincs-msg", 32)
    sigs = []
    cap = depth + 1 if shape == 0 else 2 ** depth
    for ctr in range(cap):
        sigs.append({"ctr": ctr, "ctx": "", "sig": S.shrincs_sign(msg, b"", sk, ctr, None).hex()})
    ctx = b"HybridSigner"
    sigs.append({"ctr": 1, "ctx": ctx.hex(), "sig": S.shrincs_sign(msg, ctx, sk, 1, None).hex()})
    cases.append({"shape": shape, "depth": depth, "seed": seed.hex(), "publicKey": pk.hex(), "msg": msg.hex(), "signatures": sigs})

seed = b("shrincs-seed-0-4", 48)
sk, pk = S.shrincs_keygen(seed, bytes([0, 4]))
msg = b("shrincs-msg", 32)
stateless = {"seed": seed.hex(), "shape": 0, "depth": 4, "publicKey": pk.hex(), "msg": msg.hex(),
             "sig": S.shrincs_sign(msg, b"", sk, None, None).hex(),
             "sigOptRand": S.shrincs_sign(msg, b"", sk, None, b("opt-rand", 16)).hex(), "optRand": b("opt-rand", 16).hex()}
print(json.dumps({"source": "SHRINCS/shrincs-bip impl/shrincs.py @ 0870b89 (tools/shrincs_ref_vectors.py)",
                  "stateful": cases, "stateless": stateless}, indent=1))
