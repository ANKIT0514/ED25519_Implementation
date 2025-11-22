# selftest_local.py
import os, binascii
from ed25519_ref import publickey, signature, signature_debug, checkvalid, verify_debug

def hex(b): return binascii.hexlify(b).decode()

def run_once(seed=None, message=b"hello ed25519 test"):
    if seed is None:
        seed = os.urandom(32)

    print("=== TEST RUN ===")
    print("Seed (hex):", hex(seed))
    # Derive public key using your implementation
    pk = publickey(seed)
    print("Public key (your publickey):", hex(pk))

    # Sign (regular)
    sig = signature(message, seed, pk)
    print("Signature (your signature):", hex(sig))

    # Signature debug (internals)
    dbg = signature_debug(message, seed, pk)
    print("\n--- signature_debug ---")
    for k,v in dbg.items():
        if k == "R":
            print("R.x:", v["x"])
            print("R.y:", v["y"])
            print("R.encoded:", v["encoded"])
        else:
            print(f"{k}: {v}")

    # checkvalid using your implementation
    try:
        ok = checkvalid(bytes.fromhex(dbg["signature"]), message, pk)
        print("\ncheckvalid() succeeded (internal).")
    except Exception as e:
        print("\ncheckvalid() FAILED:", e)

    # verify debug: compare SB vs R + h*A
    vdbg = verify_debug(sig, message, pk)
    print("\n--- verify_debug ---")
    for k,v in vdbg.items():
        print(f"{k}: {v}")

    print("\nFinal equality check (SB_enc == Rplus_enc):", vdbg["equal"])
    print("=== END TEST ===")

if __name__ == "__main__":
    run_once()
