"""End-to-end check of HybridSigner under Speculos (Nano S+ / Nano X, buttons), every signer.

    make TARGET=nanos2 TEST_INS=1
    speculos --model nanosp --display headless --api-port 5000 --apdu-port 9999 \
      --seed "yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow yellow" \
      build/nanos2/bin/app.elf &
    python3 -I tools/speculos/smoke.py --shrincs-ref <clone of SHRINCS/shrincs-bip at 0870b89>

Host references, independent of the device code:
  ECDSA      python-ecdsa, BIP32 recomputed from the mnemonic
  ML-DSA     dilithium-py (FIPS 204), key recomputed from the mnemonic (SLIP-10 "ML-DSA-xx seed")
  Falcon     falcon_ref.py (Falcon round 3 verify), key binding through the device
  HSS        hss_ref.py (RFC 8554 verify)
  SHRINCS    shrincs-bip reference (keygen from the mnemonic, verify, byte-equal stateful sigs)

This is the build thread's smoke test; the JS suite (js/) is the full test suite.
"""
import argparse, hashlib, hmac, json, os, struct, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import falcon_ref  # noqa: E402
import hss_ref  # noqa: E402

API = "http://127.0.0.1:5000"
MNEMONIC = " ".join(["yellow"] * 12)
H = 0x80000000

INS = dict(GET_VERSION=0x03, GET_APP_NAME=0x04, GET_PUBLIC_KEY=0x05, SET_SETTING=0x0D, PQ_KEYGEN=0x11,
           GET_SIG_CHUNK=0x12, GET_PK_CHUNK=0x13, ECDSA_SIGN_HASH=0x15, HYBRID_SIGN_HASH=0x16,
           HYBRID_SIGN_USEROP=0x17, PQ_SIGN_HASH=0x18, PQ_STEP=0x19, PQ_GET_INFO=0x1A, RUN=0x1B,
           LIST_SIGNERS=0x1C)
MLDSA44, MLDSA65, MLDSA87, FALCON512, FALCON1024, HSS, SHRINCS = 0x00, 0x01, 0x02, 0x10, 0x11, 0x20, 0x30
SECP256K1 = 0x00


# ------------------------------------------------------------------ transport

def post(path, obj):
    req = urllib.request.Request(API + path, data=json.dumps(obj).encode(), method="POST",
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        return json.loads(r.read() or b"{}")


def get(path):
    with urllib.request.urlopen(API + path, timeout=30) as r:
        return json.loads(r.read())


def screen_text():
    ev = get("/events?currentscreenonly=true")["events"]
    return " ".join(e["text"] for e in ev)


def apdu(ins, p1=0, p2=0, data=b""):
    r = post("/apdu", {"data": (bytes([0xE0, ins, p1, p2, len(data)]) + data).hex()})["data"]
    return bytes.fromhex(r[:-4]), int(r[-4:], 16)


def press(btn):
    post("/button/" + btn, {"action": "press-and-release"})


# Creating a derived stateful key (SHRINCS) ends on a choice: "stateless only"
# (safe) or "allow, key is new" (one-time signatures from the start index).
STATEFUL_CHOICE = "allow, key is new"

# Touch devices (MODEL=stax|flex): positions from ragger's touch/positions.py
MODEL = os.environ.get("MODEL", "nanosp")
TOUCH = {"stax": dict(next=(342, 606), confirm=(200, 606), hold=(200, 515), reject=(36, 606),
                      choice_confirm=(200, 515), choice_cancel=(200, 606)),
         "flex": dict(next=(430, 550), confirm=(240, 550), hold=(240, 435), reject=(55, 530),
                      choice_confirm=(240, 435), choice_cancel=(240, 550))}.get(MODEL)


def tap(xy, hold=0.0):
    if hold:
        post("/finger", {"action": "press", "x": xy[0], "y": xy[1]})
        time.sleep(hold)
        post("/finger", {"action": "release", "x": xy[0], "y": xy[1]})
    else:
        post("/finger", {"action": "press-and-release", "x": xy[0], "y": xy[1]})


def touch_step(low, approve):
    if not approve:
        tap(TOUCH["reject"])  # "Reject" on the review pages
        return
    if "hold to" in low:
        tap(TOUCH["hold"], hold=4.0)
    elif "continue anyway" in low or "accept risk" in low:
        tap(TOUCH["confirm"])
    elif low.startswith("allow one-time sigs from"):
        tap(TOUCH["choice_cancel"] if STATEFUL_CHOICE.startswith("allow") else TOUCH["choice_confirm"])
    elif low.startswith("create") and "swipe to review" not in low:
        tap(TOUCH["hold"])  # last page of a key creation review: confirm button
    else:
        tap(TOUCH["next"])


def apdu_with_ui(ins, p1, p2, data, approve):
    """Sends an APDU that opens a review, walks it, approves or rejects."""
    out = {}
    t = threading.Thread(target=lambda: out.update(r=apdu(ins, p1, p2, data)))
    t.start()
    time.sleep(0.8)
    seen = []
    for _ in range(120):
        if not t.is_alive():
            break
        low = screen_text().lower()
        seen.append(low)
        if TOUCH:
            touch_step(low, approve)
        elif approve and low.startswith("allow one-time sigs from"):
            press("right")  # the choice: its answers are the next pages
        elif approve and STATEFUL_CHOICE and low.startswith(STATEFUL_CHOICE):
            press("both")
        elif approve and ("accept risk" in low or low.startswith("sign transaction")
                        or low.startswith("create key") or low.startswith("hold to sign")):
            press("both")
        elif not approve and low.startswith("reject"):
            press("both")
        else:
            press("right")
        time.sleep(0.25)
    t.join(timeout=900)
    return out["r"], seen


def path_bytes(path):
    return bytes([len(path)]) + b"".join(struct.pack(">I", c) for c in path)


def fetch(ins, n):
    out, i = b"", 0
    while len(out) < n:
        chunk, sw = apdu(ins, i, min(255, n - len(out)))
        assert sw == 0x9000, hex(sw)
        out += chunk
        i += 1
    return out


def run():
    r, sw = apdu(INS["RUN"])
    assert sw == 0x9000, f"RUN {sw:#x}"
    ln = r[0]
    der, v = r[1:1 + ln], r[1 + ln]
    pq_len = int.from_bytes(r[2 + ln:4 + ln], "big")
    return der, v, pq_len


# ------------------------------------------------------------------ host derivations

BIP39_SEED = hashlib.pbkdf2_hmac("sha512", MNEMONIC.encode(), b"mnemonic", 2048)


def slip10_ed25519(path, key):
    I = hmac.new(key, BIP39_SEED, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    for i in path:
        I = hmac.new(c, b"\x00" + k + (i | H).to_bytes(4, "big"), hashlib.sha512).digest()
        k, c = I[:32], I[32:]
    return k, c


def bip32_secp256k1_pub(path):
    from ecdsa import SECP256k1, SigningKey
    n = SECP256k1.order
    I = hmac.new(b"Bitcoin seed", BIP39_SEED, hashlib.sha512).digest()
    k, c = int.from_bytes(I[:32], "big"), I[32:]
    for i in path:
        if i & H:
            data = b"\x00" + k.to_bytes(32, "big") + i.to_bytes(4, "big")
        else:
            pub = SigningKey.from_secret_exponent(k, curve=SECP256k1).get_verifying_key()
            data = pub.to_string("compressed") + i.to_bytes(4, "big")
        I = hmac.new(c, data, hashlib.sha512).digest()
        k, c = (int.from_bytes(I[:32], "big") + k) % n, I[32:]
    return SigningKey.from_secret_exponent(k, curve=SECP256k1).get_verifying_key()


# ------------------------------------------------------------------ checks

def check(cond, what):
    if not cond:
        raise SystemExit("FAIL: " + what)
    print("ok  ", what)


def keygen(scheme, path, params=b"", ui=False):
    if ui:
        (_, sw), _ = apdu_with_ui(INS["PQ_KEYGEN"], 0, scheme, path_bytes(path) + params, True)
        assert sw == 0x9000, f"keygen review {sw:#x}"
        r, sw = apdu(INS["RUN"])
    else:
        r, sw = apdu(INS["PQ_KEYGEN"], 0, scheme, path_bytes(path) + params)
    assert sw == 0x9000, f"keygen {sw:#x}"
    while r[0] == 1:  # building: PQ_STEP
        r, sw = apdu(INS["PQ_STEP"], 8, scheme)
        assert sw == 0x9000, f"step {sw:#x}"
        if r[0] == 0:
            return fetch(INS["GET_PK_CHUNK"], int.from_bytes(r[5:7], "big"))
    return fetch(INS["GET_PK_CHUNK"], int.from_bytes(r[1:3], "big"))


def pq_sign(scheme, path, msg, opts=b""):
    (_, sw), _ = apdu_with_ui(INS["PQ_SIGN_HASH"], 0, scheme, path_bytes(path) + msg + opts, True)
    assert sw == 0x9000, f"sign review {sw:#x}"
    der, v, n = run()
    assert len(der) == 0
    return fetch(INS["GET_SIG_CHUNK"], n)


def info(scheme, path):
    r, sw = apdu(INS["PQ_GET_INFO"], 0, scheme, path_bytes(path))
    assert sw == 0x9000, hex(sw)
    return dict(state=r[0], flags=r[1], next=int.from_bytes(r[2:6], "big"),
                capacity=int.from_bytes(r[6:10], "big"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shrincs-ref")
    ap.add_argument("--skip", default="", help="comma list: mldsa,falcon,hss,shrincs,userop")
    a = ap.parse_args()
    skip = set(a.skip.split(","))

    r, sw = apdu(INS["GET_APP_NAME"])
    check(sw == 0x9000 and r == b"HybridSigner", "app name")
    r, sw = apdu(INS["LIST_SIGNERS"])
    n = r[0]
    ids = [r[1 + 6 * i] for i in range(n)]
    print("     signers:", [hex(i) for i in ids], "ec:", list(r[2 + 6 * n:]))

    eth = [44 | H, 60 | H, 0 | H, 0, 0]
    msg = hashlib.sha256(b"hybrid signer").digest()

    # -- blind signing gate, then enable it (test build)
    _, sw = apdu(INS["PQ_SIGN_HASH"], 0, MLDSA44, path_bytes(eth) + msg)
    check(sw == 0xB00A, "blind signing off -> B00A")
    _, sw = apdu(INS["SET_SETTING"], 0, 1)
    assert sw == 0x9000

    # -- ECDSA
    from ecdsa import SECP256k1, VerifyingKey
    from ecdsa.util import sigdecode_der
    r, sw = apdu(INS["GET_PUBLIC_KEY"], 0, SECP256K1, path_bytes(eth))
    vk = bip32_secp256k1_pub(eth)
    check(sw == 0x9000 and r[1:66] == b"\x04" + vk.to_string(), "secp256k1 pubkey = BIP32 of the mnemonic")
    (_, sw), _ = apdu_with_ui(INS["ECDSA_SIGN_HASH"], 0, SECP256K1, path_bytes(eth) + msg, True)
    der, v, n = run()
    check(n == 0 and vk.verify_digest(der, msg, sigdecode=sigdecode_der), "ECDSA signature verifies")

    # -- reject, RUN without approval, approval dropped by another APDU
    (_, sw), _ = apdu_with_ui(INS["PQ_SIGN_HASH"], 0, MLDSA44, path_bytes(eth) + msg, False)
    check(sw == 0x6985, "review rejected -> 6985")
    _, sw = apdu(INS["RUN"])
    check(sw == 0x6986, "RUN without approval -> 6986")
    (_, sw), _ = apdu_with_ui(INS["PQ_SIGN_HASH"], 0, MLDSA44, path_bytes(eth) + msg, True)
    apdu(INS["GET_VERSION"])
    _, sw = apdu(INS["RUN"])
    check(sw == 0x6986, "approval dropped by another APDU")
    _, sw = apdu(INS["GET_SIG_CHUNK"], 0, 10)
    check(sw == 0x6986, "no signature to read")

    # -- ML-DSA
    if "mldsa" not in skip:
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
        for sid, impl, name in ((MLDSA44, ML_DSA_44, "ML-DSA-44"), (MLDSA65, ML_DSA_65, "ML-DSA-65"),
                                (MLDSA87, ML_DSA_87, "ML-DSA-87")):
            if sid not in ids:
                print("skip", name)
                continue
            pk = keygen(sid, eth)
            seed, _ = slip10_ed25519(eth, (name + " seed").encode())
            hpk, _ = impl.key_derive(seed)
            check(pk == hpk, f"{name} pk = SLIP-10 '{name} seed' of the mnemonic")
            sig = pq_sign(sid, eth, msg)
            check(impl.verify(pk, msg, sig), f"{name} signature verifies ({len(sig)} B)")
            (_, sw), _ = apdu_with_ui(INS["HYBRID_SIGN_HASH"], SECP256K1, sid, path_bytes(eth) + msg, True)
            der, v, n = run()
            sig = fetch(INS["GET_SIG_CHUNK"], n)
            check(vk.verify_digest(der, msg, sigdecode=sigdecode_der) and impl.verify(pk, msg, sig),
                  f"hybrid ECDSA + {name} verifies")
            _, sw = apdu(INS["GET_PK_CHUNK"], 0, 10)
            check(sw == 0x6986, "pk chunk not readable after a signature")

    # -- Falcon
    if "falcon" not in skip:
        fpath = [44 | H, 9004 | H, 0 | H, 0 | H, 0 | H]
        for sid, logn in ((FALCON512, 9), (FALCON1024, 10)):
            if sid not in ids:
                print("skip Falcon", 1 << logn)
                continue
            _, sw = apdu(INS["PQ_SIGN_HASH"], 0, sid, path_bytes(fpath) + msg)
            check(sw == 0x6A88, f"Falcon-{1 << logn} before keygen -> 6A88")
            t0 = time.time()
            pk = keygen(sid, fpath)
            print(f"     keygen {time.time() - t0:.1f}s")
            check(len(pk) == 2 << logn and keygen(sid, fpath) == pk, f"Falcon-{1 << logn} keygen idempotent")
            h = [int.from_bytes(pk[2 * i:2 * i + 2], "little") for i in range(1 << logn)]
            for k in range(2):
                sig = pq_sign(sid, fpath, msg)
                nonce = sig[:40]
                s2 = [int.from_bytes(sig[40 + 2 * i:42 + 2 * i], "little", signed=True) for i in range(1 << logn)]
                check(falcon_ref.verify(logn, h, nonce, msg, s2), f"Falcon-{1 << logn} signature {k} verifies")

    # -- HSS (random device key)
    if "hss" not in skip and HSS in ids:
        i0 = info(HSS, eth)
        check(i0["state"] == 0, "HSS: no key")
        t0 = time.time()
        pk = keygen(HSS, eth)
        print(f"     keygen {time.time() - t0:.1f}s")
        check(len(pk) == 52 and keygen(HSS, eth) == pk, "HSS keygen idempotent")
        for k in range(34):
            m = hashlib.sha256(b"hss %d" % k).digest()
            ii = info(HSS, eth)
            if ii["state"] == 2:  # renew after 32 signatures
                while True:
                    r, sw = apdu(INS["PQ_STEP"], 8, HSS)
                    assert sw == 0x9000
                    if r[0] == 0:
                        break
                ii = info(HSS, eth)
            assert ii["next"] == k, ii
            sig = pq_sign(HSS, eth, m)
            ok = hss_ref.verify(pk, m, sig)
            if k in (0, 1, 31, 32, 33):
                check(ok and len(sig) == 5212, f"HSS signature #{k} verifies")
            assert ok, k
        check(info(HSS, eth)["next"] == 34, "HSS counter 34 after 34 signatures")
        (_, sw), _ = apdu_with_ui(INS["PQ_KEYGEN"], 0, HSS, path_bytes(eth) + b"\xA5", False)
        check(sw == 0x6985 and keygen(HSS, eth) == pk and info(HSS, eth)["next"] == 34,
              "HSS replace rejected on screen: key and counter kept")

    # -- SHRINCS
    if "shrincs" not in skip and SHRINCS in ids and a.shrincs_ref:
        sys.path.insert(0, a.shrincs_ref)
        from impl import shrincs as S
        spath = [44 | H, 9005 | H, 0 | H, 0 | H, 0 | H]
        k, c = slip10_ed25519(spath, b"SHRINCS seed")
        seed48 = hashlib.sha256(b"ZKNOX-SHRINCS\x00" + k + c).digest() + \
            hashlib.sha256(b"ZKNOX-SHRINCS\x01" + k + c).digest()[:16]
        sk, hpk = S.shrincs_keygen(seed48, bytes([0, 3]))
        t0 = time.time()
        pk = keygen(SHRINCS, spath, bytes([0, 3]) + (0).to_bytes(4, "big"), ui=True)
        print(f"     keygen {time.time() - t0:.1f}s")
        check(pk == hpk, "SHRINCS pk = reference keygen from the mnemonic")
        for ctr in range(4):
            m = hashlib.sha256(b"shrincs %d" % ctr).digest()
            sig = pq_sign(SHRINCS, spath, m)
            check(sig == S.shrincs_sign(m, b"", sk, ctr, None) and S.shrincs_verify(m, sig, b"", pk),
                  f"SHRINCS stateful #{ctr} byte-equal and verifies ({len(sig)} B)")
        m = hashlib.sha256(b"stateless").digest()
        sig = pq_sign(SHRINCS, spath, m)
        check(len(sig) == 5777 and S.shrincs_verify(m, sig, b"", pk), "SHRINCS stateless after exhaustion")

    print("ALL OK")


if __name__ == "__main__":
    main()
