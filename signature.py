from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes

'''
def signatureRoot(privateKey, root: bytes) -> bytes
- Input: privateKey the examiner's private key, root the Merkle root
- Output: the signature of the root
The function signs the Merkle root with ECDSA P-256
'''
def signatureRoot(privateKey, root: bytes) -> bytes:
    return privateKey.sign(root, ec.ECDSA(hashes.SHA256()))

'''
def verifySignature(publicKey, root: bytes, signature: bytes) -> bool
- Input: publicKey the examiner's public key, root the Merkle root, signature the signature to check
- Output: True if the signature is valid, False otherwise
The function verifies that the signature corresponds to that root and that public key
'''
def verifySignature(publicKey, root: bytes, signature: bytes) -> bool:
    try:
        publicKey.verify(signature, root, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False