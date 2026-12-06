import hashlib
import os

def metadataFile(filePath: str, relativePath: str) -> dict:
    st = os.stat(filePath)
    return {
        "path": relativePath.replace("\\", "/"),
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
        "mode": st.st_mode & 0o777
    }
    
def head(metadata: dict) -> bytes:
    fields = [metadata["path"], str(metadata["size"]), str(metadata["mtime_ns"]), str(metadata["ctime_ns"]), str(metadata["mode"])]
    return ("\n".join(fields) + "\n").encode("utf-8")

def leafFile(filePath: str, relativePath: str) -> bytes:
    metadata = metadataFile(filePath, relativePath)
    h = hashlib.sha256()
    h.update(b"\x00")
    h.update(head(metadata))
    with open(filePath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.digest()