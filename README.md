# TrustVerify

TrustVerify is a command-line tool developed to ensure **file integrity** and **authenticity** using cryptographic techniques such as **SHA-256 hashing** and **RSA digital signatures**.

---

## Project Objective

The goal of this project is to detect whether a file has been modified and verify whether it comes from a trusted source.

The system combines:

- **Hashing** → to ensure integrity  
- **Digital Signatures (RSA)** → to ensure authenticity  

---

##  How It Works

### 1. Hashing (Integrity)

Each file is converted into a unique SHA-256 hash value.

- Even a small change in the file results in a completely different hash.
- This allows detection of any modification.

---

### 2. Manifest File (metadata.json)

The system generates a `metadata.json` file that stores:

- File names  
- Their corresponding hash values  

Example:

```json
{
  "test.txt": "abc123...",
  "file2.txt": "xyz456..."
}
```

This file acts as a reference for later comparisons.

### 3. Integrity Check

The system compares current file hashes with stored hashes in metadata.json.

It detects:

- Modified files
- Deleted files
- Newly added files

### 4. Digital Signature (RSA)

Hashing alone does not guarantee authenticity.

To solve this:

- A private key is used to sign the metadata file
- A public key is used to verify the signature

This ensures:

- The file has not been modified
- The file comes from a trusted source