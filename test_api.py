import unittest
from app import app

c = app.test_client()

class API(unittest.TestCase):
    def test_health(self):
        self.assertEqual(c.get("/api/health").status_code, 200)
    def test_toy_roundtrip(self):
        r = c.post("/api/toy/encrypt", json={"message": "hello", "seed": 42}).get_json()
        d = c.post("/api/toy/decrypt", json={"ciphertext_hex": r["ciphertext_hex"], "seed": 42}).get_json()
        self.assertEqual(d["plaintext"], "hello")
    def test_wrong_seed(self):
        r = c.post("/api/toy/encrypt", json={"message": "hello", "seed": 42}).get_json()
        d = c.post("/api/toy/decrypt", json={"ciphertext_hex": r["ciphertext_hex"], "seed": 43}).get_json()
        self.assertNotEqual(d["plaintext"], "hello")
    def test_reuse_attack(self):
        r = c.post("/api/attack/reuse", json={"message1": "ATTACK AT DAWN!", "message2": "RETREAT AT NOON", "seed": 7}).get_json()
        self.assertTrue(r["relation_holds"])
        self.assertEqual(r["recovered_m2_from_known_m1"], "RETREAT AT NOON")
    def test_bad_input(self):
        self.assertEqual(c.post("/api/toy/encrypt", json={"message": 5}).status_code, 400)
        self.assertEqual(c.post("/api/toy/encrypt", data="notjson").status_code, 400)
        self.assertEqual(c.post("/api/toy/decrypt", json={"ciphertext_hex": "zz", "seed": 1}).status_code, 400)
    def test_chacha_roundtrip(self):
        r = c.post("/api/chacha/encrypt", json={"message": "secret"}).get_json()
        d = c.post("/api/chacha/decrypt", json=r).get_json()
        self.assertEqual(d["plaintext"], "secret")
    def test_chacha_bad_key_length(self):
        r = c.post("/api/chacha/decrypt", json={"key_hex": "00", "nonce_hex": "00"*16, "ciphertext_hex": "00"})
        self.assertEqual(r.status_code, 400)
    def test_nonce_demo(self):
        r = c.post("/api/chacha/nonce-demo", json={"message1": "ATTACK AT DAWN", "message2": "RETREAT AT NOON"}).get_json()
        self.assertFalse(r["unique_nonce_leaks"])
        self.assertTrue(r["reused_nonce_leaks"])
    def test_crib(self):
        r = c.post("/api/attack/reuse", json={"message1": "ATTACK AT DAWN ON FRIDAY", "message2": "RETREAT AT NOON TOMORROW", "seed": 7}).get_json()
        d = c.post("/api/attack/crib-drag", json={"c1_hex": r["c1_hex"], "c2_hex": r["c2_hex"], "crib": "DAWN"}).get_json()
        self.assertEqual(d["results"][10]["text"], " NOO")


class Page(unittest.TestCase):
    def test_home_page(self):
        r = c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Stream Cipher", r.data)
        r.close()

unittest.main()