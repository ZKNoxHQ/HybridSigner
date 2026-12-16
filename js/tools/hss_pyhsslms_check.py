"""Independent HSS check with pyhsslms (pip install pyhsslms).
Reads JSON on stdin: {"publicKey": hex, "items": [{"msg": hex, "sig": hex}, ...]}
Prints one JSON list of booleans (HssPublicKey.verify of each item)."""
import json, sys
from pyhsslms.pyhsslms import HssPublicKey

d = json.load(sys.stdin)
pk = HssPublicKey.deserialize(bytes.fromhex(d["publicKey"]))
out = []
for it in d["items"]:
    try:
        out.append(bool(pk.verify(bytes.fromhex(it["msg"]), bytes.fromhex(it["sig"]))))
    except Exception:
        out.append(False)
print(json.dumps(out))
