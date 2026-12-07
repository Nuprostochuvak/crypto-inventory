# FAKE test fixture for crypto-inventory.
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

def make_keys():
    signing = ec.generate_private_key(ec.SECP256R1())
    archive = ec.generate_private_key(ec.SECP384R1())
    device = ed25519.Ed25519PrivateKey.generate()
    backup = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return signing, archive, device, backup
