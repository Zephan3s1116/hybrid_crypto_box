# Hybrid Crypto Box

Hybrid encryption in Python using X25519 key exchange, HKDF-SHA256 key derivation, and AES-256-GCM.

## Run

```bash
pip install -r requirements.txt
python demo.py
python -m unittest discover -s tests
```

## Envelope Fields

Includes `ephemeral_public_key` (PEM), `salt`, `nonce`, `aad`, and `ciphertext` (base64).
