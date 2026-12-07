import hashing, merkle, signature, manifest
from keys import getPrivateKey
import shutil
from pathlib import Path

'''
def listFiles(origin: Path) -> list
- Input: origin the root path to collect
- Output: a sorted list of relative file paths
The function returns every regular file under the origin in deterministic order
'''
def listFiles(origin: Path) -> list:
    paths = []
    for p in origin.rglob("*"):
        if p.is_file() and not p.is_symlink():
            paths.append(p.relative_to(origin).as_posix())
    return sorted(paths)

'''
def package(path: str, pathPackage: str, privatePath: str, password: str, case: dict) -> dict
- Input: path the origin path, pathPackage the case folder, privatePath the private key path, password the private key password, case the case metadata
- Output: the generated manifest as a dict
The function copies the files, computes the leaves, builds the tree, signs the root and writes the manifest
'''    
def package(path: str, pathPackage: str, privatePath: str, password: str, case: dict) -> dict:
    origin = Path(path)
    copyPath = Path(pathPackage) / "copy"
    if copyPath.exists():
        raise ValueError("The copy already exists")
    copyPath.mkdir(parents=True, exist_ok=True)
    
    paths = listFiles(origin)
    if not paths:
        raise ValueError(f"\nPath: {origin} doesn't exist")
    files, leaves = [], []
    for p in paths:
        src = origin / p
        dst = copyPath / p
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        metadata = hashing.metadataFile(str(dst), p)
        leaf = hashing.leafFile(str(dst), p)
        files.append({"path": p, "leaf": leaf, "hash": hashing.contentHash(str(dst)), "size": metadata["size"], "mtime": metadata["mtime_ns"],
                        "mode": metadata["mode"]})
        leaves.append(leaf)
        
    root = merkle.root(leaves)
    privateKey = getPrivateKey(privatePath, password)
    signatureRoot = signature.signatureRoot(privateKey, root)
    
    man = manifest.buildManifest(case, files, root, signatureRoot)
    manifest.saveManifest(man, str(Path(pathPackage)/"manifest.json"))
    return man