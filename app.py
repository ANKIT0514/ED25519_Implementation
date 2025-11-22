# app.py
from flask import Flask, render_template, request, jsonify
import os

from ed25519_ref import publickey, signature, signature_debug, checkvalid

app = Flask(__name__, template_folder='templates')
STORE = {}

@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------
# KEY GENERATION (Seed + Public Key)
# ---------------------------------------------------
@app.route("/generate-key", methods=["POST"])
def generate_key():
    seed = os.urandom(32)
    pub = publickey(seed)

    kid = os.urandom(8).hex()
    STORE[kid] = {
        "seed": seed.hex(),
        "public_key": pub.hex()
    }

    return jsonify({
        "kid": kid,
        "public_key": pub.hex()
    })


# ---------------------------------------------------
# SIGN MESSAGE
# ---------------------------------------------------
@app.route("/sign", methods=["POST"])
def sign_message():
    data = request.json or {}
    kid = data.get("kid")

    # Fix hidden newline from textarea
    raw_msg = data.get("message", "") or ""
    clean_msg = raw_msg.rstrip("\n")
    message = clean_msg.encode()

    if kid not in STORE:
        return jsonify({"error": "Unknown key ID"}), 400

    seed = bytes.fromhex(STORE[kid]["seed"])
    pub = bytes.fromhex(STORE[kid]["public_key"])

    sig = signature(message, seed, pub)

    return jsonify({
        "signature": sig.hex(),
        "clean_message_used": clean_msg
    })


# ---------------------------------------------------
# DEBUG SIGN (Return internal ED25519 values)
# ---------------------------------------------------
@app.route("/debug-sign", methods=["POST"])
def debug_sign():
    data = request.json or {}
    kid = data.get("kid")

    raw_msg = data.get("message", "") or ""
    clean_msg = raw_msg.rstrip("\n")
    message = clean_msg.encode()

    if kid not in STORE:
        return jsonify({"error": "Unknown key ID"}), 400

    seed = bytes.fromhex(STORE[kid]["seed"])
    pub = bytes.fromhex(STORE[kid]["public_key"])

    dbg = signature_debug(message, seed, pub)

    dbg.update({
        "seed": seed.hex(),
        "public_key": pub.hex(),
        "message": clean_msg
    })

    return jsonify(dbg)


# ---------------------------------------------------
# VERIFY SIGNATURE
# ---------------------------------------------------
@app.route("/verify", methods=["POST"])
def verify_signature():
    data = request.json or {}

    pk = data.get("public_key")
    sig = data.get("signature")

    # Fix hidden newline from textarea
    raw_msg = data.get("message", "") or ""
    clean_msg = raw_msg.rstrip("\n")
    msg = clean_msg.encode()

    try:
        checkvalid(bytes.fromhex(sig), msg, bytes.fromhex(pk))
        return jsonify({
            "valid": True,
            "clean_message_used": clean_msg
        })
    except Exception as e:
        return jsonify({
            "valid": False,
            "error": str(e),
            "clean_message_used": clean_msg
        })


# ---------------------------------------------------
# SERVER START
# ---------------------------------------------------
if __name__ == "__main__":
    print("🚀 Running on http://127.0.0.1:5000")
    app.run(debug=True)
