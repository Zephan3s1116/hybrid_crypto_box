from box.crypto_box import decrypt_with_key, encrypt_for_recipient, from_json, generate_keypair, to_json

def main():
    priv, pub = generate_keypair()
    env = encrypt_for_recipient(pub, b"Rotate production API keys before 02:00 UTC.", aad=b"env:prod|service:auth")
    raw = to_json(env)
    print(raw)
    print("Decrypted:", decrypt_with_key(priv, from_json(raw)).decode("utf-8"))

if __name__ == "__main__":
    main()
