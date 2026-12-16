"""Peak app-stack use per operation, on a DEBUG_OS_STACK_CONSUMPTION=1 TEST_INS=1 build.

    MODEL=stax python3 -I tools/speculos/stack.py
Speculos runs the crypto syscalls on the app stack, so the figures are an upper bound.
"""
import hashlib, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smoke as s  # noqa: E402

H = s.H


def raw(cla, ins, p1, p2):
    r = s.post("/apdu", {"data": bytes([cla, ins, p1, p2, 0]).hex()})["data"]
    return bytes.fromhex(r[:-4]), int(r[-4:], 16)


def measure(label, fn):
    _, sw = raw(0xB0, 0x57, 0, 1)
    assert sw == 0x9000, f"stack init {sw:#x}"
    try:
        fn()
        ok = "ok"
    except Exception as e:  # report and go on
        ok = f"FAILED {e}"
    r, sw = raw(0xB0, 0x57, 1, 1)
    used = int.from_bytes(r[:4], "big") if sw == 0x9000 else -1
    print(f"{label:34s} {used:6d}  {ok}", flush=True)
    return used


def main():
    only = set(sys.argv[1:])
    _, sw = s.apdu(s.INS["SET_SETTING"], 0, 1)
    assert sw == 0x9000
    r, _ = s.apdu(s.INS["LIST_SIGNERS"])
    ids = [r[1 + 6 * i] for i in range(r[0])]
    msg = hashlib.sha256(b"stack").digest()
    eth = [44 | H, 60 | H, 0 | H, 0, 0]
    pq = [44 | H, 9005 | H, 0 | H, 0 | H, 0 | H]
    res = {}

    def want(x):
        return not only or x in only

    if want("ecdsa"):
        def ec():
            (_, sw), _ = s.apdu_with_ui(s.INS["ECDSA_SIGN_HASH"], 0, s.SECP256K1, s.path_bytes(eth) + msg, True)
            assert sw == 0x9000, hex(sw)
            s.run()
        res["ecdsa sign"] = measure("ecdsa sign", ec)
    names = {0x00: "mldsa44", 0x01: "mldsa65", 0x02: "mldsa87", 0x10: "falcon512", 0x11: "falcon1024"}
    for i, n in names.items():
        if i not in ids or not want(n):
            continue
        res[n + " keygen"] = measure(n + " keygen", lambda: s.keygen(i, pq))
        res[n + " keygen again"] = measure(n + " keygen again", lambda: s.keygen(i, pq))

        def hyb(i=i):
            (_, sw), _ = s.apdu_with_ui(s.INS["HYBRID_SIGN_HASH"], s.SECP256K1, i,
                                        s.path_bytes(pq) + msg, True)
            assert sw == 0x9000, hex(sw)
            s.run()
        res[n + " hybrid sign"] = measure(n + " hybrid sign", hyb)
    if s.HSS in ids and want("hss"):
        res["hss keygen+build"] = measure("hss keygen+build", lambda: s.keygen(s.HSS, pq, b"\x01" + bytes(32)))
        for k in range(3):
            res[f"hss sign {k}"] = measure(f"hss sign {k}", lambda: s.pq_sign(s.HSS, pq, msg))
    if s.SHRINCS in ids and want("shrincs"):
        res["shrincs keygen"] = measure("shrincs keygen",
                                        lambda: s.keygen(s.SHRINCS, pq, bytes([0, 3]) + (0).to_bytes(4, "big"), ui=True))
        res["shrincs sign"] = measure("shrincs sign", lambda: s.pq_sign(s.SHRINCS, pq, msg))
        res["shrincs stateless"] = measure("shrincs stateless", lambda: s.pq_sign(s.SHRINCS, pq, msg, b"\x01"))
    print("MAX", max(res.values()))


if __name__ == "__main__":
    main()
