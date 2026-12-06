from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes

def signatureRoot(privateKey, root: bytes) -> bytes:
    return privateKey.sign(root, ec.ECDSA(hashes.SHA256()))

def verifySignature(publicKey, root: bytes, signature: bytes) -> bool:
    try:
        publicKey.verify(signature, root, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False