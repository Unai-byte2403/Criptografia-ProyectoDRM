"""
This module contains cryptographic utilities for password hashing, key generation,
serialization of asymmetric keys (RSA) in PEM format, AEAD encryption (AES-256-GCM),
RSA-OAEP key encapsulation, and RSA-PSS digital signatures.
"""

import hashlib
import os
from pathlib import Path
from typing import Tuple

from cryptography.exceptions import InvalidKey, InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from config.data_config import get_client_key_paths, get_developer_key_paths

# CONSTANTES
RSA_PUBLIC_EXPONENT = 65537
RSA_KEY_SIZE = 2048
PBKDF2_ITERATIONS = 600_000
SALT_SIZE_BYTES = 16
DERIVED_KEY_SIZE_BYTES = 32
NONCE_SIZE = 12  # Tamaño del nonce para AES-GCM (12 bytes es estándar y seguro)


# 1. AUTENTICACIÓN Y HASHING DE CONTRASEÑAS (PBKDF2HMAC + SHA-256)

def hash_data(data: str) -> str:
    """Generate a secure hash using a 16-byte random salt and PBKDF2HMAC."""
    salt = os.urandom(SALT_SIZE_BYTES)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=DERIVED_KEY_SIZE_BYTES,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    derived_key = kdf.derive(data.encode("utf-8"))
    return f"{salt.hex()}${derived_key.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against its stored hash ('salt_hex$hash_hex')."""
    try:
        salt_hex, hash_hex = stored_hash.split("$")
        salt = bytes.fromhex(salt_hex)
        expected_key = bytes.fromhex(hash_hex)

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=DERIVED_KEY_SIZE_BYTES,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
        )
        kdf.verify(password.encode("utf-8"), expected_key)
        return True
    except (InvalidKey, InvalidSignature, ValueError, TypeError):
        return False


# 2. GESTIÓN DE CLAVES ASIMÉTRICAS Y SERIALIZACIÓN EN FORMATO .PEM

def generate_and_save_rsa_keys(
    user_id: str,
    password: str,
    key_path_helper=get_client_key_paths,
) -> Tuple[Path, Path]:
    """Generate an RSA-2048 key pair and save both keys in PEM format."""
    priv_path, pub_path = key_path_helper(user_id)
    priv_path.parent.mkdir(parents=True, exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )

    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )

    public_key = private_key.public_key()
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path.write_bytes(pem_private)
    pub_path.write_bytes(pem_public)
    return priv_path, pub_path


def generate_and_save_developer_rsa_keys(
    user_id: str, password: str
) -> Tuple[Path, Path]:
    """Generate and save an RSA key pair for a developer."""
    return generate_and_save_rsa_keys(user_id, password, get_developer_key_paths)


def generate_and_save_server_keys(private_path: Path, public_path: Path) -> Tuple[Path, Path]:
    """Generate an unencrypted server RSA-2048 wrapping key pair."""
    private_path.parent.mkdir(parents=True, exist_ok=True)
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )
    private_path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    public_path.write_bytes(private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return private_path, public_path


def reencrypt_private_key(priv_path: Path, old_password: str, new_password: str) -> None:
    """Decrypt the .pem private key using the old password and re-encrypt it with the new one."""
    pem_data = priv_path.read_bytes()
    private_key = serialization.load_pem_private_key(
        pem_data, password=old_password.encode("utf-8")
    )
    new_pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(new_password.encode("utf-8")),
    )
    priv_path.write_bytes(new_pem_bytes)


def load_private_key(priv_path: Path, password: str):
    """Load and decrypt a private key from a PEM file on disk."""
    pem_data = priv_path.read_bytes()
    return serialization.load_pem_private_key(
        pem_data, password=password.encode("utf-8")
    )


def load_public_key(pub_path: Path):
    """Load a public key from a PEM file on disk."""
    pem_data = pub_path.read_bytes()
    return serialization.load_pem_public_key(pem_data)


def public_key_fingerprint(public_key) -> str:
    """Return a SHA-256 fingerprint for a public RSA key."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


# 3. CIFRADO SIMÉTRICO AUTENTICADO (AES-256-GCM)

def create_aes_key() -> bytes:
    """Generate a new AES-256 key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_data_AES(data: bytes) -> Tuple[bytes, bytes, bytes]:
    """Encrypt binary data using AES-GCM and return (nonce, encrypted_data, key)."""
    key = create_aes_key()
    nonce = os.urandom(NONCE_SIZE)
    encrypted_data = AESGCM(key).encrypt(nonce, data, None)
    return nonce, encrypted_data, key


def decrypt_data_AES(encrypted_data: bytes, key: bytes) -> bytes:
    """Decrypt binary data ('nonce || ciphertext_with_tag') using AES-GCM."""
    nonce = encrypted_data[:NONCE_SIZE]
    ciphertext = encrypted_data[NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ciphertext, None)


# 4. ENCAPSULADO ASIMÉTRICO (RSA-OAEP) Y FIRMA DIGITAL (RSA-PSS)

def encrypt_key_rsa(public_key, aes_key: bytes) -> bytes:
    """Encrypt an AES symmetric key using a client's RSA public key (RSA-OAEP-SHA256)."""
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Unsupported public key type for encryption.")
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decrypt_key_rsa(private_key, encrypted_aes_key: bytes) -> bytes:
    """Decrypt an AES symmetric key using a client's RSA private key (RSA-OAEP-SHA256)."""
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("Unsupported private key type for decryption.")
    return private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def sign_data(private_key, data: bytes) -> bytes:
    """Sign data using an RSA private key (RSA-PSS-SHA256)."""
    if isinstance(private_key, rsa.RSAPrivateKey):
        return private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            algorithm=hashes.SHA256(),
        )
    raise ValueError("Unsupported private key type for signing.")


def verify_signature(public_key, signature: bytes, data: bytes) -> bool:
    """Verify a signature using an RSA public key (RSA-PSS-SHA256)."""
    try:
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                algorithm=hashes.SHA256(),
            )
        else:
            raise ValueError("Unsupported public key type for verification.")
        return True
    except InvalidSignature:
        return False
