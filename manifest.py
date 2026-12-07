from datetime import datetime, timezone
from pathlib import Path
import json

'''
def dateToString(ns: int) -> str
- Input: ns a timestamp in nanoseconds
- Output: the date as a string in UTC
The function converts a nanoseconds timestamp to a readable UTC date
'''
def dateToString(ns: int) -> str:
    return datetime.fromtimestamp(ns / 1_000_000_000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

'''
def buildManifest(case: dict, files: list, root: bytes, signature: bytes) -> dict
- Input: case the case metadata, files the list of collected files, root the Merkle root, signature the signature of the root
- Output: the manifest as a dict
The function builds the manifest with the algorithms, case data, root, signature and per-file information
'''
def buildManifest(case: dict, files: list, root: bytes, signature: bytes) -> dict:
    return {
        "version": "1.0",
        "datetime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "algorithms": {
            "hash": "SHA-256",
            "Tree": "Merkle",
            "Signature": "ECDSA P-256"
        },
        "case": case,
        "root": root.hex(),
        "signature": signature.hex(),
        "total_files": len(files),
        "files": [{"path": a["path"], "leaf": a["leaf"].hex(), "hash": a["hash"].hex(), "size_bytes": a["size"], "mtime": dateToString(a["mtime"]),
                    "mode": format(a["mode"], "03o")} for a in files]
    }
  
'''
def saveManifest(manifest: dict, path: str) -> None
- Input: manifest the manifest dict, path the output file path 
- Output: None
The function writes the manifest to disk as deterministic JSON
'''  
def saveManifest(manifest: dict, path: str) -> None:
    text = json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True)
    Path(path).write_text(text, encoding="utf-8")
    
'''
def loadManifest(path: str) -> dict
- Input: path the manifest file path
- Output: the manifest as a dict
The function reads the manifest from disk
'''
def loadManifest(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))

'''
def leavesManifest(manifest: dict) -> dict
- Input: manifest the manifest dict
- Output: a dict mapping each path to its leaf digest
The function extracts the leaves from the manifest to compare them during verification
'''
def leavesManifest(manifest: dict) -> dict:
    return {a["path"]: bytes.fromhex(a["leaf"]) for a in manifest["files"]}

'''
def sortedLeaves(manifest: dict) -> list
- Input: manifest the manifest dict
- Output: the list of the leaf digest in stored order
The function returns the leaves in order to rebuild the tree
'''
def sortedLeaves(manifest: dict) -> list:
    return [bytes.fromhex(a["leaf"]) for a in manifest["files"]]

'''
def rootManifest(manifest: dict) -> bytes
- Input: manifest the manifest dict
- Output: the Merkle root
The function returns the root from the manifest
'''
def rootManifest(manifest: dict) -> bytes:
    return bytes.fromhex(manifest["root"])

'''
def signatureManifest(manifest: dict) -> bytes
- Input: manifest the manifest dict
- Output: the signature
The function returns the signature from the manifest
'''
def signatureManifest(manifest: dict) -> bytes:
    return bytes.fromhex(manifest["signature"])