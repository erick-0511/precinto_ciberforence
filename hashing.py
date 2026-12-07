import hashlib
import os

'''
def metadataFile(filePath: str, relativePath: str) -> dict
- Input: filePath an absolute file path, relativePath the path relative to the collection root
- Output: a dict with the file metadata
The function extracts the file metadata
'''
def metadataFile(filePath: str, relativePath: str) -> dict:
    st = os.stat(filePath)
    return {
        "path": relativePath.replace("\\", "/"),
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "mode": st.st_mode & 0o777
    }
    
'''
def header(metadata: dict) -> bytes
- Input: metadata a dict with the file metadata
- Output: header as bytes
The function serializes the metadata so it can be hashed into the leaf
'''
def header(metadata: dict) -> bytes:
    fields = [metadata["path"], str(metadata["size"]), str(metadata["mtime_ns"]), str(metadata["mode"])]
    return ("\n".join(fields) + "\n").encode("utf-8")

'''
def contentHash(filePath: str) -> bytes
- Input: filePath an absolute file path
- Output: the digest (SHA-256) of the file content
The function computes the SHA-256 of the file content only, reading it in chunks
'''
def contentHash(filePath: str) -> bytes:
    h = hashlib.sha256()
    with open(filePath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.digest()

'''
def leafFile(filePath: str, relativePath: str) -> bytes
- Input: filePath an absolute file path, relativePath the path relative to the collection root
- Output: the leaf digest
The function computes the Merkle leaf as SHA-256 (0x00 + header + content)
'''
def leafFile(filePath: str, relativePath: str) -> bytes:
    metadata = metadataFile(filePath, relativePath)
    h = hashlib.sha256()
    h.update(b"\x00")
    h.update(header(metadata))
    with open(filePath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.digest()