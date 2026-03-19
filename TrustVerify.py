import hashlib
import argparse
import os
import json

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes


# ---------------- HASH ----------------
def hash_file(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


# ---------------- MANIFEST ----------------
def create_manifest(folder_path):
    manifest = {}

    for filename in os.listdir(folder_path):
        file_path = os.path.join(folder_path, filename)

        if os.path.isfile(file_path) and filename != "metadata.json":
            manifest[filename] = hash_file(file_path)

    metadata_path = os.path.join(folder_path, "metadata.json")

    with open(metadata_path, "w") as f:
        json.dump(manifest, f, indent=4)

    return manifest


# ---------------- CHECK ----------------
def check_integrity(folder_path):
    metadata_path = os.path.join(folder_path, "metadata.json")

    if not os.path.exists(metadata_path):
        print("❌ metadata.json not found!")
        return

    with open(metadata_path, "r") as f:
        stored_manifest = json.load(f)

    current_files = os.listdir(folder_path)

    # Mevcut dosyaları kontrol et
    for filename in current_files:
        if filename == "metadata.json":
            continue

        file_path = os.path.join(folder_path, filename)

        if os.path.isfile(file_path):
            current_hash = hash_file(file_path)

            if filename in stored_manifest:
                if current_hash != stored_manifest[filename]:
                    print(f"⚠️ {filename} has been modified!")
                else:
                    print(f"✅ {filename} is OK")
            else:
                print(f"⚠️ {filename} is new (not in metadata)")

    # Silinen dosyaları kontrol et
    for filename in stored_manifest:
        if filename not in current_files:
            print(f"⚠️ {filename} is missing!")


# ---------------- KEY GENERATION ----------------
def generate_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    # PRIVATE KEY
    with open("private_key.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    # PUBLIC KEY
    with open("public_key.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    print("✅ Keys generated!")


# ---------------- SIGN ----------------
def sign_metadata(metadata_path):
    with open("private_key.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open(metadata_path, "rb") as f:
        data = f.read()

    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    with open("signature.sig", "wb") as f:
        f.write(signature)

    print("✅ Metadata signed!")


# ---------------- VERIFY ----------------
def verify_signature(metadata_path):
    with open("public_key.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())

    with open(metadata_path, "rb") as f:
        data = f.read()

    with open("signature.sig", "rb") as f:
        signature = f.read()

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("✅ Signature is VALID (trusted)")

    except Exception:
        print("❌ Signature is INVALID (tampered!)")


# ---------------- MAIN ----------------
def main():
    parser = argparse.ArgumentParser(description="TrustVerify CLI Tool")
    subparsers = parser.add_subparsers(dest="command")

    # HASH
    hash_parser = subparsers.add_parser("hash", help="Generate SHA-256 hash")
    hash_parser.add_argument("file")

    # MANIFEST
    manifest_parser = subparsers.add_parser("manifest", help="Create metadata.json")
    manifest_parser.add_argument("folder")

    # CHECK
    check_parser = subparsers.add_parser("check", help="Check integrity")
    check_parser.add_argument("folder")

    # KEYGEN
    subparsers.add_parser("keygen", help="Generate RSA keys")

    # SIGN
    sign_parser = subparsers.add_parser("sign", help="Sign metadata")
    sign_parser.add_argument("file")

    # VERIFY
    verify_parser = subparsers.add_parser("verify", help="Verify signature")
    verify_parser.add_argument("file")

    args = parser.parse_args()

    if args.command == "hash":
        print(hash_file(args.file))

    elif args.command == "manifest":
        print(json.dumps(create_manifest(args.folder), indent=4))

    elif args.command == "check":
        check_integrity(args.folder)

    elif args.command == "keygen":
        generate_keys()

    elif args.command == "sign":
        sign_metadata(args.file)

    elif args.command == "verify":
        verify_signature(args.file)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()