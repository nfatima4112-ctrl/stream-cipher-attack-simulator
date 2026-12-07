"""
Flask backend for the Stream Cipher Simulator (educational use only).
Wraps the functions in stream_sim.py as a JSON API.
Run:  python app.py      ->  http://127.0.0.1:5000
"""
import os
from flask import Flask, jsonify, request, send_file
import stream_sim as ss

app = Flask(__name__)
WARNING = "Toy keystream is INSECURE - for education only."
MAX_LEN = 10_000  # basic input limit


class BadRequest(Exception):
    pass


# ---------- helpers ----------
def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise BadRequest("Send a JSON object as the request body.")
    return data


def text(data, name):
    v = data.get(name)
    if not isinstance(v, str):
        raise BadRequest(f"'{name}' must be a string.")
    if len(v) > MAX_LEN:
        raise BadRequest(f"'{name}' is too long (max {MAX_LEN}).")
    return v


def integer(data, name, default=None):
    v = data.get(name, default)
    if not isinstance(v, int) or isinstance(v, bool):
        raise BadRequest(f"'{name}' must be an integer.")
    return v


def hexbytes(data, name, size=None):
    try:
        b = bytes.fromhex(text(data, name))
    except ValueError:
        raise BadRequest(f"'{name}' must be valid hex.")
    if size is not None and len(b) != size:
        raise BadRequest(f"'{name}' must be {size} bytes ({size*2} hex chars).")
    return b


@app.errorhandler(BadRequest)
def bad_request(e):
    return jsonify(error=str(e)), 400


@app.errorhandler(ValueError)
def value_error(e):
    return jsonify(error=str(e)), 400


@app.errorhandler(404)
def not_found(e):
    return jsonify(error="Endpoint not found."), 404


# ---------- endpoints ----------
@app.get("/")
def index():
    """Serve the web interface."""
    return send_file(os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html"))


@app.get("/api/health")
def health():
    return jsonify(status="ok", warning=WARNING)


@app.post("/api/toy/encrypt")
def toy_encrypt():
    d = body()
    msg = text(d, "message").encode("utf-8")
    seed = integer(d, "seed")
    return jsonify(
        warning=WARNING,
        plaintext_hex=msg.hex(),
        keystream_hex=ss.toy_keystream(seed, len(msg)).hex(),
        ciphertext_hex=ss.toy_encrypt(msg, seed).hex(),
    )


@app.post("/api/toy/decrypt")
def toy_decrypt():
    d = body()
    ct = hexbytes(d, "ciphertext_hex")
    seed = integer(d, "seed")
    pt = ss.toy_decrypt(ct, seed)
    return jsonify(warning=WARNING,
                   plaintext=pt.decode("utf-8", "replace"),
                   plaintext_hex=pt.hex())


@app.post("/api/attack/reuse")
def reuse_attack():
    d = body()
    m1 = text(d, "message1").encode("utf-8")
    m2 = text(d, "message2").encode("utf-8")
    seed = integer(d, "seed")
    c1, c2 = ss.reuse_encrypt(m1, m2, seed)
    x = ss.xor_of_ciphertexts(c1, c2)
    return jsonify(
        warning="KEYSTREAM REUSED - " + WARNING,
        c1_hex=c1.hex(), c2_hex=c2.hex(),
        c1_xor_c2_hex=x.hex(),
        m1_xor_m2_hex=ss.xor_bytes(m1[:len(x)], m2[:len(x)]).hex(),
        relation_holds=(x == ss.xor_bytes(m1[:len(x)], m2[:len(x)])),
        recovered_m2_from_known_m1=ss.known_plaintext_recover(c1, c2, m1)
            .decode("utf-8", "replace"),
    )


@app.post("/api/attack/crib-drag")
def crib_drag():
    d = body()
    c1 = hexbytes(d, "c1_hex")
    c2 = hexbytes(d, "c2_hex")
    crib = text(d, "crib").encode("utf-8")
    if not crib:
        raise BadRequest("'crib' must not be empty.")
    results = [{"position": i, "text": ss.printable(p)}
               for i, p in ss.crib_drag(c1, c2, crib)]
    return jsonify(results=results)


@app.post("/api/chacha/encrypt")
def chacha_encrypt():
    d = body()
    msg = text(d, "message").encode("utf-8")
    key = hexbytes(d, "key_hex", 32) if "key_hex" in d else os.urandom(32)
    nonce = hexbytes(d, "nonce_hex", 16) if "nonce_hex" in d else os.urandom(16)
    return jsonify(key_hex=key.hex(), nonce_hex=nonce.hex(),
                   ciphertext_hex=ss.chacha20_encrypt(key, nonce, msg).hex())


@app.post("/api/chacha/decrypt")
def chacha_decrypt():
    d = body()
    key = hexbytes(d, "key_hex", 32)
    nonce = hexbytes(d, "nonce_hex", 16)
    ct = hexbytes(d, "ciphertext_hex")
    pt = ss.chacha20_decrypt(key, nonce, ct)
    return jsonify(plaintext=pt.decode("utf-8", "replace"))


@app.post("/api/chacha/nonce-demo")
def chacha_nonce_demo():
    d = body()
    m1 = text(d, "message1").encode("utf-8")
    m2 = text(d, "message2").encode("utf-8")
    n = min(len(m1), len(m2))
    key, nonce = ss.new_chacha_params()
    other = os.urandom(16)
    uniq = ss.xor_of_ciphertexts(ss.chacha20_encrypt(key, nonce, m1),
                                 ss.chacha20_encrypt(key, other, m2))
    reuse = ss.xor_of_ciphertexts(ss.chacha20_encrypt(key, nonce, m1),
                                  ss.chacha20_encrypt(key, nonce, m2))
    target = ss.xor_bytes(m1[:n], m2[:n])
    return jsonify(unique_nonce_leaks=(uniq == target),
                   reused_nonce_leaks=(reuse == target))


if __name__ == "__main__":
    # Local development server. For public hosting, use a production WSGI server.
    app.run(host="127.0.0.1", port=5000, debug=False)