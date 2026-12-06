import hashing, merkle, signature, manifest
from keys import getPrivateKey
import shutil
from pathlib import Path

def listFiles(origin: Path) -> list:
    paths = []
    for p in origin.rglob("*"):
        if p.is_file() and not p.is_symlink():
            paths.append(p.relative_to(origin).as_posix())
    return sorted(paths)
    
def package(path: str, pathPackage: str, privatePath: str, password: str, case: dict) -> dict:
    origin = Path(path)
    copyPath = Path(pathPackage) / "copy"
    if copyPath.exists():
        raise ValueError("The copy already exists")
    copyPath.mkdir(parents=True, exist_ok=True)
    
    paths = listFiles(origin)
    if not paths:
        raise ValueError(f"\nPath: {origin} doesn't exists")
    files, leaves = [], []
    for p in paths:
        src = origin / p
        dst = copyPath / p
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dst)
        leaf = hashing.leafFile(str(dst), p)
        files.append({"path": p, "leaf": leaf})
        leaves.append(leaf)
        
    root = merkle.root(leaves)
    privateKey = getPrivateKey(privatePath, password)
    signatureRoot = signature.signatureRoot(privateKey, root)
    
    man = manifest.buildManifest(case, files, root, signatureRoot)
    manifest.saveManifest(man, str(Path(pathPackage)/"manifest.json"))
    return man