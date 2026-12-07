import os, unittest
from stream_sim import *

M1, M2 = b"ATTACK AT DAWN ON FRIDAY", b"RETREAT AT NOON TOMORROW"

class T(unittest.TestCase):
    def test1_roundtrip(self):
        self.assertEqual(toy_decrypt(toy_encrypt(M1, 5), 5), M1)
    def test2_wrong_keystream(self):
        self.assertNotEqual(toy_decrypt(toy_encrypt(M1, 5), 6), M1)
    def test3_reuse_relation(self):
        c1, c2 = reuse_encrypt(M1, M2, 9)
        self.assertEqual(xor_of_ciphertexts(c1, c2), xor_bytes(M1, M2))
    def test4_unequal_length(self):
        with self.assertRaises(ValueError):
            xor_bytes(b"ab", b"abc")
    def test5_known_plaintext(self):
        c1, c2 = reuse_encrypt(M1, M2, 9)
        self.assertEqual(known_plaintext_recover(c1, c2, M1), M2)
    def test6_empty_and_unicode(self):
        self.assertEqual(toy_decrypt(toy_encrypt(b"", 1), 1), b"")
        u = "سلام 你好".encode()
        self.assertEqual(toy_decrypt(toy_encrypt(u, 1), 1), u)
    def test7_chacha_roundtrip(self):
        k, n = new_chacha_params()
        self.assertEqual(chacha20_decrypt(k, n, chacha20_encrypt(k, n, M1)), M1)
    def test8_chacha_unique_nonce_no_leak(self):
        k, n = new_chacha_params()
        c1, c2 = chacha20_encrypt(k, n, M1), chacha20_encrypt(k, os.urandom(16), M2)
        self.assertNotEqual(xor_of_ciphertexts(c1, c2), xor_bytes(M1, M2))
    def test9_chacha_nonce_reuse_leaks(self):
        k, n = new_chacha_params()
        c1, c2 = chacha20_encrypt(k, n, M1), chacha20_encrypt(k, n, M2)
        self.assertEqual(xor_of_ciphertexts(c1, c2), xor_bytes(M1, M2))


class RFC(unittest.TestCase):
    def test10_pure_python_rfc8439_vector(self):
        # RFC 8439 section 2.4.2 test vector
        key = bytes(range(32))
        nonce12 = bytes.fromhex("000000000000004a00000000")
        pt = (b"Ladies and Gentlemen of the class of '99: If I could offer "
              b"you only one tip for the future, sunscreen would be it.")
        nonce16 = (1).to_bytes(4, "little") + nonce12
        ct = chacha20_pure(key, nonce16, pt)
        self.assertTrue(ct.hex().startswith("6e2e359a2568f98041ba0728dd0d6981"))
        self.assertEqual(chacha20_pure(key, nonce16, ct), pt)

    def test11_pure_matches_library(self):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        except ImportError:
            self.skipTest("cryptography not available")
        k, n = os.urandom(32), os.urandom(16)
        data = os.urandom(300)
        e = Cipher(algorithms.ChaCha20(k, n), mode=None).encryptor()
        self.assertEqual(chacha20_pure(k, n, data), e.update(data))

unittest.main()