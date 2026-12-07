"""
Stream Cipher Encryption and Attack Simulator  (Educational use only)
Toy ciphers here are INSECURE. Real protection = vetted library (ChaCha20).
"""
import os
import sys

WARNING = "[WARNING] Toy keystream is INSECURE - for education only."


# ---------- 1. Core XOR ----------
def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Bytewise XOR. Lengths must match (explicit, safe handling)."""
    if len(a) != len(b):
        raise ValueError(f"Length mismatch: {len(a)} vs {len(b)}")
    return bytes(x ^ y for x, y in zip(a, b))


# ---------- 2. Toy keystream (INSECURE) ----------
def toy_keystream(seed: int, length: int) -> bytes:
    """Linear congruential generator -> bytes. Predictable; NOT secure."""
    state = seed & 0xFFFFFFFF
    out = bytearray()
    for _ in range(length):
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        out.append((state >> 16) & 0xFF)
    return bytes(out)


def toy_encrypt(message: bytes, seed: int) -> bytes:
    return xor_bytes(message, toy_keystream(seed, len(message)))


toy_decrypt = toy_encrypt  # XOR is its own inverse


# ---------- 3. Keystream-reuse attack ----------
def reuse_encrypt(m1: bytes, m2: bytes, seed: int):
    """Encrypt two messages with the SAME keystream (the mistake)."""
    n = max(len(m1), len(m2))
    ks = toy_keystream(seed, n)
    c1 = xor_bytes(m1, ks[:len(m1)])
    c2 = xor_bytes(m2, ks[:len(m2)])
    return c1, c2


def xor_of_ciphertexts(c1: bytes, c2: bytes) -> bytes:
    """C1 xor C2 = M1 xor M2 (truncated to shorter length)."""
    n = min(len(c1), len(c2))
    return xor_bytes(c1[:n], c2[:n])


def known_plaintext_recover(c1: bytes, c2: bytes, known_m1: bytes) -> bytes:
    """If attacker knows M1, then M2 = (C1 xor C2) xor M1."""
    x = xor_of_ciphertexts(c1, c2)
    n = min(len(x), len(known_m1))
    return xor_bytes(x[:n], known_m1[:n])


def crib_drag(c1: bytes, c2: bytes, crib: bytes):
    """Slide a guessed word along M1 xor M2; readable output = right guess."""
    x = xor_of_ciphertexts(c1, c2)
    results = []
    for i in range(len(x) - len(crib) + 1):
        piece = xor_bytes(x[i:i + len(crib)], crib)
        results.append((i, piece))
    return results


def printable(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


# ---------- 4. ChaCha20 (RFC 8439) ----------
# Uses the vetted 'cryptography' library when it can be loaded. If the OS
# blocks it (e.g. Windows Application Control), a pure-Python implementation
# of RFC 8439 is used instead (verified against the RFC test vector).
# Nonce here is 16 bytes: 4-byte little-endian counter + 12-byte nonce,
# the same layout the 'cryptography' library uses.

def _rotl(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def _chacha_block(key, counter, nonce12):
    import struct
    const = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    init = list(const) + list(struct.unpack("<8I", key)) + [counter] + \
        list(struct.unpack("<3I", nonce12))
    s = init[:]
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12); _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14); _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15); _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13); _quarter(s, 3, 4, 9, 14)
    out = [(s[i] + init[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_pure(key: bytes, nonce16: bytes, data: bytes) -> bytes:
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("key must be 32 bytes, nonce 16 bytes")
    counter = int.from_bytes(nonce16[:4], "little")
    nonce12 = nonce16[4:]
    out = bytearray()
    for i in range(0, len(data), 64):
        block = _chacha_block(key, (counter + i // 64) & 0xFFFFFFFF, nonce12)
        chunk = data[i:i + 64]
        out += bytes(a ^ b for a, b in zip(chunk, block))
    return bytes(out)


def chacha20_encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        enc = Cipher(algorithms.ChaCha20(key, nonce), mode=None).encryptor()
        return enc.update(data) + enc.finalize()
    except ImportError:  # library missing or blocked by the OS
        return chacha20_pure(key, nonce, data)


chacha20_decrypt = chacha20_encrypt


def new_chacha_params():
    """Fresh 256-bit key and 128-bit nonce from OS secure RNG."""
    return os.urandom(32), os.urandom(16)


# ---------- 5. Demo / CLI ----------
def demo_basic():
    print("\n=== Demo 1: Basic XOR encryption ===\n" + WARNING)
    msg = input("Enter a message: ").encode("utf-8")
    seed = 42
    c = toy_encrypt(msg, seed)
    print("Plaintext bytes :", msg.hex())
    print("Keystream       :", toy_keystream(seed, len(msg)).hex())
    print("Ciphertext      :", c.hex())
    print("Decrypted       :", toy_decrypt(c, seed).decode("utf-8", "replace"))
    print("Wrong seed      :", printable(toy_decrypt(c, 43)))


def demo_reuse():
    print("\n=== Demo 2: Keystream reuse attack ===\n" + WARNING)
    m1 = b"ATTACK AT DAWN ON FRIDAY"
    m2 = b"RETREAT AT NOON TOMORROW"
    c1, c2 = reuse_encrypt(m1, m2, seed=7)
    print("[!] SAME KEYSTREAM USED FOR BOTH MESSAGES")
    print("C1      :", c1.hex())
    print("C2      :", c2.hex())
    print("C1^C2   :", xor_of_ciphertexts(c1, c2).hex())
    print("M1^M2   :", xor_bytes(m1, m2).hex(), " <- identical!")
    print("\nKnown-plaintext: attacker knows M1 ->")
    print("Recovered M2 =", known_plaintext_recover(c1, c2, m1).decode())
    print("\nCrib dragging with guess 'DAWN':")
    for i, p in crib_drag(c1, c2, b"DAWN"):
        print(f"  pos {i:2d}: {printable(p)}")


def demo_chacha():
    print("\n=== Demo 3: Vetted ChaCha20 (unique nonce each time) ===")
    key, n1 = new_chacha_params()
    n2 = os.urandom(16)
    m1, m2 = b"ATTACK AT DAWN ON FRIDAY", b"RETREAT AT NOON TOMORROW"
    c1, c2 = chacha20_encrypt(key, n1, m1), chacha20_encrypt(key, n2, m2)
    print("Decrypt OK:", chacha20_decrypt(key, n1, c1) == m1)
    print("C1^C2 == M1^M2 ?", xor_of_ciphertexts(c1, c2) == xor_bytes(m1, m2))
    c3 = chacha20_encrypt(key, n1, m2)  # nonce reused (mistake)
    print("[!] Nonce reused -> C1^C3 == M1^M2 ?",
          xor_of_ciphertexts(c1, c3) == xor_bytes(m1, m2))
    print("Lesson: even ChaCha20 breaks if key+nonce repeat.")


def demo_lengths():
    print("\n=== Demo 4: Unequal lengths ===")
    try:
        xor_bytes(b"short", b"muchlongerkey")
    except ValueError as e:
        print("Safely rejected:", e)


def main():
    menu = {"1": demo_basic, "2": demo_reuse, "3": demo_chacha,
            "4": demo_lengths}
    while True:
        print("\n--- Stream Cipher Simulator ---")
        print("1 Basic XOR  2 Reuse attack  3 ChaCha20  4 Lengths  0 Exit")
        ch = input("Choice: ").strip()
        if ch == "0":
            sys.exit(0)
        menu.get(ch, lambda: print("Invalid choice"))()


if __name__ == "__main__":
    main()