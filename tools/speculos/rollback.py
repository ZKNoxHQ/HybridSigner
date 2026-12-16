"""Stateful keys after an app update, a backup restore, or a cut storage write.

Runs its own Speculos instances (Nano S+), keeping the app NVRAM in a file:
  1. create an HSS key and a SHRINCS slot, sign with both;
  2. erase only the app's own NVM (what an update / reinstall / restore does;
     the App Storage is kept) and restart: HSS must answer B00B, SHRINCS must
     sign stateless only; HSS KEYGEN A5 then gives a new usable key;
  3. restart untouched: the new HSS key keeps signing (no retire);
  4. put back an older App Storage image under the same app NVM (a restore
     onto the installed app): the keys whose counters went back are retired;
  5. break the App Storage CRC (a cut write) and restart: keys are retired,
     not erased.

    python3 -I tools/speculos/rollback.py build/nanos2/bin/app.elf   # TEST_INS=1 build
"""
import hashlib, os, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import smoke as s  # noqa: E402

H = s.H
ELF = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/nanos2/bin/app.elf")
WORK = tempfile.mkdtemp(prefix="hs-rollback-")
NV = os.path.join(WORK, "main_nvram.bin")


def sym(name):
    out = subprocess.run(["arm-none-eabi-nm", ELF], capture_output=True, text=True).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and p[2] == name:
            return int(p[0], 16)
    raise SystemExit("no symbol " + name)


NVM_BASE = sym("_nvram_data")
# the app's own NVM: every N_* variable, after the App Storage (app_storage_real)
N_STORAGE = min(sym(n) for n in ("N_storage_real", "N_mirrors_real"))
assert sym("app_storage_real") == NVM_BASE and N_STORAGE > NVM_BASE
proc = None


def start(load):
    global proc
    stop()
    args = ["speculos", "--model", "nanosp", "--display", "headless", "--api-port", "5000",
            "--apdu-port", "9999", "--save-nvram", "--seed", s.MNEMONIC, ELF]
    if load:
        args.insert(-1, "--load-nvram")
    proc = subprocess.Popen(args, cwd=WORK, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            s.get("/events?currentscreenonly=true")
            break
        except Exception:
            time.sleep(0.2)
    time.sleep(1)
    _, sw = s.apdu(s.INS["SET_SETTING"], 0, 1)  # blind signing (app NVM: lost by an update)
    assert sw == 0x9000


def stop():
    global proc
    if proc is not None:
        proc.terminate()
        proc.wait(10)
        proc = None
        time.sleep(0.5)


def patch(fn):
    b = bytearray(open(NV, "rb").read())
    fn(b)
    open(NV, "wb").write(bytes(b))


def sign_sw(scheme, path, msg, opts=b""):
    (_, sw), _ = s.apdu_with_ui(s.INS["PQ_SIGN_HASH"], 0, scheme, s.path_bytes(path) + msg + opts, True)
    if sw != 0x9000:
        return sw, None
    _, _, n = s.run()
    return sw, s.fetch(s.INS["GET_SIG_CHUNK"], n)


def main():
    dev = [44 | H, 60 | H, 0 | H, 0, 0]
    sp = [44 | H, 9005 | H, 0 | H, 0 | H, 0 | H]
    sp2 = [44 | H, 9005 | H, 0 | H, 0 | H, 1 | H]
    msg = hashlib.sha256(b"rollback").digest()
    try:
        start(load=False)
        hpk = s.keygen(s.HSS, dev, b"\x01" + bytes(range(32)))
        sw, sig = sign_sw(s.HSS, dev, msg)
        s.check(sw == 0x9000 and len(sig) == 5212, "HSS signs before the update")
        spk = s.keygen(s.SHRINCS, sp, bytes([0, 3]) + (0).to_bytes(4, "big"), ui=True)
        sw, sig = sign_sw(s.SHRINCS, sp, msg)
        s.check(sw == 0x9000 and len(sig) == 548, "SHRINCS signs stateful before the update")
        stop()

        # -- update / reinstall / restore: app NVM erased, App Storage kept
        patch(lambda b: b.__setitem__(slice(N_STORAGE - NVM_BASE, len(b)), bytes(len(b) - (N_STORAGE - NVM_BASE))))
        start(load=True)
        i = s.info(s.HSS, dev)
        s.check(i["state"] == 1 and i["flags"] & 0x08, "HSS key kept but exhausted after the update")
        sw, _ = sign_sw(s.HSS, dev, msg)
        s.check(sw == 0xB00B, "HSS sign -> B00B after the update")
        i = s.info(s.SHRINCS, sp)
        s.check(i["state"] == 1 and i["flags"] & 0x08, "SHRINCS slot kept, stateless-only")
        sw, sig = sign_sw(s.SHRINCS, sp, msg)
        s.check(sw == 0x9000 and len(sig) == 5777, "SHRINCS signs stateless after the update")
        r, sw = s.apdu(s.INS["PQ_KEYGEN"], 0, s.SHRINCS, s.path_bytes(sp) + bytes([0, 3]) + (0).to_bytes(4, "big"))
        s.check(sw == 0x9000 and s.fetch(s.INS["GET_PK_CHUNK"], 48) == spk,
                "SHRINCS keygen returns the same slot, not a fresh counter")
        s.check(s.info(s.SHRINCS, sp)["flags"] & 0x08, "SHRINCS still stateless-only")
        npk = s.keygen(s.HSS, dev, b"\xA5", ui=True)
        s.check(npk != hpk, "HSS KEYGEN A5 (approved) gives a new key")
        sw, sig = sign_sw(s.HSS, dev, msg)
        s.check(sw == 0x9000, "new HSS key signs")
        s.keygen(s.SHRINCS, sp2, bytes([0, 3]) + (0).to_bytes(4, "big"), ui=True)
        sw, sig = sign_sw(s.SHRINCS, sp2, msg)
        s.check(sw == 0x9000 and len(sig) == 548, "new SHRINCS slot signs stateful")
        stop()
        old_storage = open(NV, "rb").read()[:N_STORAGE - NVM_BASE]  # HSS q=1, slot 2 next=1

        # -- plain restart: nothing retired
        start(load=True)
        sw, _ = sign_sw(s.HSS, dev, msg)
        s.check(sw == 0x9000 and s.info(s.HSS, dev)["next"] == 2, "plain restart: HSS keeps signing")
        sw, sig = sign_sw(s.SHRINCS, sp2, msg)
        s.check(sw == 0x9000 and len(sig) == 564, "plain restart: SHRINCS keeps signing stateful")
        stop()

        # -- an older App Storage image restored under the same app NVM
        patch(lambda b: b.__setitem__(slice(0, len(old_storage)), old_storage))
        start(load=True)
        i = s.info(s.HSS, dev)
        s.check(i["next"] == 1 and i["flags"] & 0x08, "older App Storage: HSS (q went back) exhausted")
        sw, _ = sign_sw(s.HSS, dev, msg)
        s.check(sw == 0xB00B, "older App Storage: HSS sign -> B00B")
        i = s.info(s.SHRINCS, sp2)
        s.check(i["next"] == 1 and i["flags"] & 0x08, "older App Storage: SHRINCS slot stateless-only")
        sw, sig = sign_sw(s.SHRINCS, sp2, msg)
        s.check(sw == 0x9000 and len(sig) == 5777, "older App Storage: SHRINCS signs stateless")
        stop()

        # -- cut write: App Storage CRC no longer matches
        patch(lambda b: b.__setitem__(0, b[0] ^ 0xFF))
        start(load=True)
        i = s.info(s.HSS, dev)
        s.check(i["state"] == 1 and i["flags"] & 0x08, "corrupted storage: HSS kept, exhausted (not erased)")
        i = s.info(s.SHRINCS, sp)
        s.check(i["state"] == 1 and i["flags"] & 0x08, "corrupted storage: SHRINCS slot kept, stateless-only")
        sw, sig = sign_sw(s.SHRINCS, sp, msg)
        s.check(sw == 0x9000 and len(sig) == 5777, "SHRINCS signs stateless after recovery")
        stop()
        print("ALL OK")
    finally:
        stop()


if __name__ == "__main__":
    main()
