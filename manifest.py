from datetime import datetime, timezone
from pathlib import Path
import json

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
        "files": [{"path": a["path"], "leaf": a["leaf"].hex()} for a in files]
    }
    
def saveManifest(manifest: dict, path: str) -> None:
    text = json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True)
    Path(path).write_text(text, encoding="utf-8")
    
def loadManifest(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))

def leavesManifest(manifest: dict) -> dict:
    return {a["path"]: bytes.fromhex(a["leaf"]) for a in manifest["files"]}

def sortedLeaves(manifest: dict) -> list:
    return [bytes.fromhex(a["leaf"]) for a in manifest["files"]]

def rootManifest(manifest: dict) -> bytes:
    return bytes.fromhex(manifest["root"])

def signatureManifest(manifest: dict) -> bytes:
    return bytes.fromhex(manifest["signature"])