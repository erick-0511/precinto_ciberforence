# Precinto

**Verifiable logical collection forensic tool**

Precinto is a command-line tool for the **logical collection of digital evidence** with **integrity and authenticity verification**. It operates on a file path (for example, a forensic image mounted read-only), copies its contents into a sealed package, builds a **Merkle tree** over the collected files and **signs the root** with public-key cryptography.

Anyone can later verify, **independently and offline**, that the package has not been altered and that it was sealed by the legitimate examiner. This supports the **chain of custody** of the evidence and detects whether anything was modified during analysis.

> Project for the **Cyber Forensics** course.

---

## Features

- **Logical collection** of the files under a path into a self-contained package.
- **Integrity** guaranteed by a **Merkle tree** (SHA-256): any change to any file alters the root.
- **Authenticity and non-repudiation** through a **digital signature using ECDSA over the P-256 curve (NIST SECP256R1)**.
- **Offline verification**: only the package and the examiner's public key are needed; no internet, database or the original tool required.
- **Alteration localization**: reports exactly which files were **modified**, **missing** or **added**.
- **No blockchain and no database**: each case is a self-contained folder (a *Digital Evidence Bag* approach).
- **Cross-platform**: works on Windows and Linux.

---

## Requirements

- **Python 3.10 or higher** (the `match/case` statement is used).
- The **`cryptography`** library.

Everything else (`hashlib`, `json`, `pathlib`, `getpass`, `os`, `sys`, `shutil`, `datetime`) is part of the Python standard library.

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/erick-0511/precinto.git
cd precinto

# 2. (Optional, recommended) create a virtual environment
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux:
source venv/bin/activate

# 3. Install the dependency
pip install -r requirements.txt
```

If you prefer not to use `requirements.txt`:

```bash
pip install cryptography
```

---

## Running

```bash
# Windows
python main.py

# Linux
python3 main.py
```

A console menu is shown:

```
===== PRECINTO =====
1. Key generation
2. Generate package
3. Verify package
4. Clear CLI
5. Exit
```

---

## Project structure

| File            | Responsibility |
|-----------------|-----------------|
| `main.py`       | Command-line interface (menu) and case orchestration. |
| `keys.py`       | Generation and loading of the ECDSA P-256 key pair (the private key is stored encrypted). |
| `hashing.py`    | Computes the tree **leaves**: `SHA-256(0x00 ‖ metadata ‖ content)`, and the content hash. |
| `merkle.py`     | Builds the **Merkle tree**, computes the root, the inclusion proof and the alteration localization. |
| `signature.py`  | Signs and verifies the root with ECDSA P-256 + SHA-256. |
| `manifest.py`   | Builds, saves and reads the **manifest** (JSON). |
| `collector.py`  | Collection: walks the path, copies the files and assembles the package. |

---

## Detailed usage

All cases are stored in a base folder inside the user's home directory:

```
~/Precinto/<case_name>/
├── config.json          # case data (name, investigator, observations and origin)
├── keys/
│   ├── privateKey.pem   # private key (encrypted)
│   └── publicKey.pem    # public key
├── copy/                # logical copy of the evidence
└── manifest.json        # the seal: root, signature, leaves and per-file metadata
```

### 1. Generate case and keys (`Key generation`)
Creates the case folder and generates the key pair. It asks for:
- **Case name** (becomes the folder name).
- **Investigator name**.
- **Observations**.
- **Password** to encrypt the private key (hidden while typing).

Result: `keys/privateKey.pem`, `keys/publicKey.pem` and `config.json` are created.

### 2. Generate the package (`Generate package`)
Seals the evidence of an existing case. It asks for:
- The **case** (chosen from a numbered list).
- The **origin path** (the folder to collect, e.g. a read-only mounted image).
- The **private key password**.

Result: `copy/` with the copied files and `manifest.json` with the signed root.

> A case that already has a sealed package **cannot be sealed again** (the evidence is immutable).

### 3. Verify the package (`Verify package`)
Checks an already sealed package. It asks only for the **case** (by number). It reports two independent results:
- **Authenticity (signature):** whether the signature matches the root and the examiner's public key.
- **Integrity (files):** whether the files in `copy/` are still intact. If not, it lists exactly which files were **modified**, **missing** or **added**.

### 4. Clear console / 5. Exit

---

## How it works

### Sealing
1. The origin path is walked in **deterministic order** (regular files, sorted by path).
2. Each file is copied into the package with `shutil.copy2` (preserving the `mtime`).
3. The **leaf** of each file is computed: `SHA-256(0x00 ‖ header ‖ content)`, where the header is its canonical metadata (path, size, `mtime`, permissions).
4. The **Merkle tree** is built bottom-up. Internal nodes are `SHA-256(0x01 ‖ left ‖ right)`; if a level has an odd number of nodes, the leftover node is **promoted** unchanged.
5. The **root** is obtained and **signed** with the examiner's private key (ECDSA P-256 + SHA-256).
6. The **manifest** is written with the root, the signature and each file's information.

> **Domain separation:** the `0x00` prefix on leaves and `0x01` on internal nodes prevents the second-preimage attack on the tree (an internal node can never be reinterpreted as a leaf).

### Verification
1. The leaves of the current files in `copy/` are recomputed.
2. They are compared against the leaves stored in the manifest → any change is detected and **localized**.
3. The **signature** is verified against the root and the public key.
4. The package is **valid** only if the signature is valid **and** the files are intact.

---

## Manifest format

```json
{
  "version": "1.0",
  "datetime": "2026-12-06T23:25:43Z",
  "algorithms": {
    "hash": "SHA-256",
    "Tree": "Merkle",
    "Signature": "ECDSA P-256"
  },
  "case": {
    "name": "001_Test",
    "investigator_name": "Erick",
    "observations": "...",
    "origin": "C:\\...\\evidence"
  },
  "root": "01aff13c...",
  "signature": "30450220...",
  "total_files": 2,
  "files": [
    {
      "path": "Document.docx",
      "leaf": "870b17e9...",
      "hash": "4c737d15...",
      "size_bytes": 586,
      "mtime": "2026-11-25T03:54:16Z",
      "mode": "666"
    }
  ]
}
```

- **`root`** — Merkle tree root (the value that is signed).
- **`signature`** — ECDSA signature of the root, in DER format (hex).
- **`leaf`** — the file's leaf in the tree (includes metadata + content).
- **`hash`** — SHA-256 of the **content only**, so it can be cross-checked with standard tools (`sha256sum`, `Get-FileHash`, FTK, etc.).
- **`mtime`** — last content modification, in UTC.
- All dates are in **UTC** (`Z` suffix).

---

## Security properties

| Property | How it is achieved |
|----------|--------------------|
| **Integrity** | Merkle tree: any change to a file alters its leaf and therefore the root. |
| **Authenticity** | Only the holder of the examiner's private key could have signed the root. |
| **Non-repudiation** | The signature binds the seal to the examiner's private key. |
| **Availability** | The package is self-contained and verifiable offline, with no external services. |
| **Key confidentiality** | The private key is stored encrypted (PKCS#8, password); on Linux its permissions are restricted to the owner. |

---

## Limitations and future work

- Include the case metadata within the signed data.
- Support key rotation and trusted timestamping.