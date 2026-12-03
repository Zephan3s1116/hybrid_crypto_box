import base64, unittest
from cryptography.exceptions import InvalidTag
from box.crypto_box import decrypt_with_key, encrypt_for_recipient, from_json, generate_keypair, to_json

class TestCryptoBox(unittest.TestCase):
    def test_roundtrip(self):
        priv, pub = generate_keypair()
        env = encrypt_for_recipient(pub, b"secret-token", aad=b"ctx:v1")
        self.assertEqual(decrypt_with_key(priv, from_json(to_json(env))), b"secret-token")

    def test_wrong_key_and_tamper(self):
        priv, pub = generate_keypair()
        wrong_priv, _ = generate_keypair()
        env = encrypt_for_recipient(pub, b"payload", aad=b"ctx:v1")
        with self.assertRaises(InvalidTag):
            decrypt_with_key(wrong_priv, env)
        bad = dict(env)
        raw = bytearray(base64.b64decode(bad["ciphertext"], validate=True))
        raw[0] ^= 0xFF
        bad["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(InvalidTag):
            decrypt_with_key(priv, bad)

if __name__ == "__main__":
    unittest.main()
