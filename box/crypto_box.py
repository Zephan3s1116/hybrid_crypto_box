import base64, json, os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO_CONTEXT = b"hybrid_crypto_box:x25519-hkdf-sha256-aes256gcm:v1"

def generate_keypair():
    priv = x25519.X25519PrivateKey.generate()
    return priv, priv.public_key()

def export_public_key_pem(pub):
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")

def load_public_key_pem(pem_str):
    pub = serialization.load_pem_public_key(pem_str.encode("utf-8"))
    if not isinstance(pub, x25519.X25519PublicKey):
        raise TypeError("Expected X25519 public key")
    return pub

def _derive_aes_key(shared_secret, salt):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO_CONTEXT).derive(shared_secret)

def encrypt_for_recipient(recipient_pub, plaintext, aad=b""):
    eph_priv, eph_pub = generate_keypair()
    secret = eph_priv.exchange(recipient_pub)
    salt, nonce = os.urandom(16), os.urandom(12)
    key = _derive_aes_key(secret, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad if aad else None)
    return {"version": 1, "alg": "X25519-HKDF-SHA256-AES-256-GCM", "ephemeral_public_key": export_public_key_pem(eph_pub), "salt": base64.b64encode(salt).decode("ascii"), "nonce": base64.b64encode(nonce).decode("ascii"), "aad": base64.b64encode(aad).decode("ascii"), "ciphertext": base64.b64encode(ct).decode("ascii")}

def decrypt_with_key(recipient_priv, env):
    eph_pub = load_public_key_pem(env["ephemeral_public_key"])
    salt = base64.b64decode(env["salt"].encode("ascii"), validate=True)
    nonce = base64.b64decode(env["nonce"].encode("ascii"), validate=True)
    aad = base64.b64decode(env.get("aad", "").encode("ascii"), validate=True)
    ct = base64.b64decode(env["ciphertext"].encode("ascii"), validate=True)
    key = _derive_aes_key(recipient_priv.exchange(eph_pub), salt)
    return AESGCM(key).decrypt(nonce, ct, aad if aad else None)

def to_json(env):
    return json.dumps(env, indent=2)

def from_json(raw):
    return json.loads(raw)
