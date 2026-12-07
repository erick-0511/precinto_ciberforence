from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pathlib import Path
import os

'''
def keyGeneration(dir: str, password: str) -> None
- Input: dir a path, password a password of keys
- Output: None
The function generates a key pair (public and private)
'''
def keyGeneration(dir: str, password: str) -> None:
    dirKeys = Path(dir)
    dirKeys.mkdir(parents=True, exist_ok=True)
    privatePath = dirKeys / "privateKey.pem"
    publicPath = dirKeys / "publicKey.pem"
    
    if privatePath.exists() or publicPath.exists():
        raise FileExistsError("\nThe key pair already exists")
    
    privateKey = ec.generate_private_key(ec.SECP256R1())
    publicKey = privateKey.public_key()
    
    privatePEM = privateKey.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8,
                                            encryption_algorithm=serialization.BestAvailableEncryption(password.encode()))
    publicPEM = publicKey.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
    privatePath.write_bytes(privatePEM)
    publicPath.write_bytes(publicPEM)
    
    try:
        os.chmod(privatePath, 0o600)
    except (NotImplementedError, OSError):
        pass
    
'''
def getPrivateKey(privatePath: str, password: str)
- Input: privatePath a private key path, password a password of private key
- Output: privateKey a decrypted private key
The function decrypts the private key with the password
'''
def getPrivateKey(privatePath: str, password: str):
    data = Path(privatePath).read_bytes()
    return serialization.load_pem_private_key(data, password=password.encode())

'''
def getPublicKey(publicPath: str)
- Input: publicPath a public key path
- Output: publicKey a user's public key
The function returns the user's public key
'''
def getPublicKey(publicPath: str):
    data = Path(publicPath).read_bytes()
    return serialization.load_pem_public_key(data)

