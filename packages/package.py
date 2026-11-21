"""
This module provides the Package class for creating, signing, verifying, and decrypting
encrypted program packages. It handles AES encryption of binaries, RSA encryption of AES
keys, and digital signatures for integrity and authenticity
"""

import base64
import hashlib
import hmac
import io
import json
import zipfile
from pathlib import Path
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization

from utils.crypto import (
    decrypt_data_AES,
    decrypt_key_rsa,
    encrypt_data_AES,
    encrypt_key_rsa,
    sign_data,
    verify_signature,
)

MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "signature.bin"
PROGRAM_NAME = "encrypted-program.bin"
AES_KEY_NAME = "encrypted-aes-key.bin"
PUBLIC_KEY_NAME = "sender-public-key.pem"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(data: dict) -> bytes:
    return json.dumps(
        data, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


class Package:
    """
    This class represents a secure package for distributing encrypted binaries with 
    integrity and authenticity checks
    """
    def __init__(
        self,
        binary_id: str,
        name: str,
        developer_id: str,
        encrypted_package_path: Optional[str] = None,
        encrypted_aes_key: Optional[bytes] = None,
    ):
        self.binary_id = binary_id
        self.name = name
        self.developer_id = developer_id
        self.encrypted_package_path = encrypted_package_path
        self.encrypted_aes_key = encrypted_aes_key

    def to_dict(self) -> dict:
        """ Serialize metadata to JSON-compatible dict (encoding AES key in Base64) """
        encoded_key = (
            base64.b64encode(self.encrypted_aes_key).decode("utf-8")
            if isinstance(self.encrypted_aes_key, bytes)
            else self.encrypted_aes_key
        )
        return {
            "id": self.binary_id,
            "name": self.name,
            "developer_id": self.developer_id,
            "encrypted_package_path": self.encrypted_package_path,
            "encrypted_aes_key": encoded_key,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Package":
        """ Reconstruct a Package instance from a BinaryProgramStore dictionary """
        raw_key = data.get("encrypted_aes_key")
        decoded_key = (
            base64.b64decode(raw_key) if isinstance(raw_key, str) else raw_key
        )
        return cls(
            binary_id=data["id"],
            name=data["name"],
            developer_id=data["developer_id"],
            encrypted_package_path=data.get("encrypted_package_path"),
            encrypted_aes_key=decoded_key,
        )

    def _encrypt_binary(self, binary_path) -> Tuple[bytes, bytes]:
        try:
            binary_data = Path(binary_path).read_bytes()
        except OSError as error:
            raise ValueError(f"Error reading binary file: {error}") from error

        nonce, encrypted_data, key = encrypt_data_AES(binary_data)
        return nonce + encrypted_data, key

    def _encrypt_aes_key_for_server(
        self, aes_key_for_encryption: bytes, server_public_key
    ) -> None:
        self.encrypted_aes_key = encrypt_key_rsa(
            server_public_key, aes_key_for_encryption
        )

    def _create_manifest(
        self,
        encrypted_binary: bytes,
        private_key,
        public_key,
        server_public_key,
    ):
        public_key_bytes = public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        public_key_der = public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        signing_key_der = private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if public_key_der != signing_key_der:
            raise ValueError("The public key does not match the signing private key.")

        if not isinstance(self.encrypted_aes_key, bytes):
            raise ValueError("The server-wrapped AES key is missing.")

        files = {
            PROGRAM_NAME: _sha256(encrypted_binary),
            AES_KEY_NAME: _sha256(self.encrypted_aes_key),
            PUBLIC_KEY_NAME: _sha256(public_key_bytes),
        }
        server_public_key_der = server_public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return {
            "format": "drm-package-1",
            "metadata": {
                "binary_id": self.binary_id,
                "name": self.name,
                "developer_id": self.developer_id,
            },
            "encryption": {
                "program": "AES-256-GCM",
                "aes_key_wrap": "RSA-OAEP-SHA256",
                "server_key_id": _sha256(server_public_key_der),
            },
            "signature": {
                "algorithm": "RSA-PSS-SHA256",
                "public_key": PUBLIC_KEY_NAME,
                "key_id": _sha256(public_key_der),
            },
            "files": files,
        }, public_key_bytes

    def prepare_base_package(
        self,
        binary_path,
        server_public_key,
        private_key,
        public_key,
    ) -> Tuple[bytes, bytes]:
        """Create a developer-signed base ZIP package."""
        encrypted_binary, aes_key_for_encryption = self._encrypt_binary(binary_path)
        self._encrypt_aes_key_for_server(
            aes_key_for_encryption, server_public_key
        )

        manifest, public_key_bytes = self._create_manifest(
            encrypted_binary,
            private_key,
            public_key,
            server_public_key,
        )
        manifest_bytes = _canonical_json(manifest)
        signature = sign_data(private_key, manifest_bytes)

        package_stream = io.BytesIO()
        with zipfile.ZipFile(
            package_stream, "w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            archive.writestr(PROGRAM_NAME, encrypted_binary)
            archive.writestr(AES_KEY_NAME, self.encrypted_aes_key)
            archive.writestr(PUBLIC_KEY_NAME, public_key_bytes)
            archive.writestr(MANIFEST_NAME, manifest_bytes)
            archive.writestr(SIGNATURE_NAME, signature)

        package_bytes = package_stream.getvalue()
        if self.encrypted_package_path:
            try:
                out_path = Path(self.encrypted_package_path)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(package_bytes)
            except OSError as error:
                raise ValueError(f"Error writing package: {error}") from error

        return package_bytes, signature

    @staticmethod
    def build_client_package(
        base_package_bytes: bytes, aes_key: bytes, client_public_key
    ) -> bytes:
        """
        Create a personalized .vlt package by encrypting the AES key with the client's RSA
        public key
        """
        client_encrypted_aes_key = encrypt_key_rsa(client_public_key, aes_key)

        out_stream = io.BytesIO()
        with (
            zipfile.ZipFile(io.BytesIO(base_package_bytes), "r") as src_archive,
            zipfile.ZipFile(out_stream, "w", compression=zipfile.ZIP_DEFLATED) as dst_archive,
        ):
            for item_name in src_archive.namelist():
                if item_name == AES_KEY_NAME:
                    dst_archive.writestr(AES_KEY_NAME, client_encrypted_aes_key)
                else:
                    dst_archive.writestr(item_name, src_archive.read(item_name))

        return out_stream.getvalue()

    @staticmethod
    def verify_package(
        package_bytes: bytes,
        trusted_public_key=None,
        personalized: bool = False,
    ) -> bool:
        """Verify signature and immutable hashes in base or personalized packages."""
        with zipfile.ZipFile(io.BytesIO(package_bytes), "r") as archive:
            required = {
                PROGRAM_NAME,
                AES_KEY_NAME,
                PUBLIC_KEY_NAME,
                MANIFEST_NAME,
                SIGNATURE_NAME,
            }
            if not required.issubset(archive.namelist()):
                return False

            manifest_bytes = archive.read(MANIFEST_NAME)
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            if _canonical_json(manifest) != manifest_bytes:
                return False

            for filename, expected_hash in manifest.get("files", {}).items():
                if personalized and filename == AES_KEY_NAME:
                    continue
                if _sha256(archive.read(filename)) != expected_hash:
                    return False

            bundled_key = serialization.load_pem_public_key(
                archive.read(PUBLIC_KEY_NAME)
            )
            public_key = trusted_public_key or bundled_key
            if not verify_signature(
                public_key, archive.read(SIGNATURE_NAME), manifest_bytes
            ):
                return False

            expected_key_id = manifest["signature"]["key_id"]
            actual_key_der = public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            return hmac.compare_digest(expected_key_id, _sha256(actual_key_der))

    @staticmethod
    def verify_personalized_package(
        package_bytes: bytes, trusted_public_key=None
    ) -> bool:
        """Verify a developer-signed package after client key replacement."""
        return Package.verify_package(
            package_bytes,
            trusted_public_key=trusted_public_key,
            personalized=True,
        )

    @classmethod
    def extract_and_decrypt_program(
        cls,
        package_bytes: bytes,
        client_private_key,
        trusted_public_key=None,
    ) -> Tuple[bytes, dict]:
        """
        Verify authenticity/integrity, unwrap AES key with client's RSA private key, and
        decrypt binary
        """
        if not cls.verify_personalized_package(
            package_bytes, trusted_public_key=trusted_public_key
        ):
            raise InvalidSignature("La firma digital o integridad del paquete no es válida.")

        with zipfile.ZipFile(io.BytesIO(package_bytes), "r") as archive:
            manifest = json.loads(archive.read(MANIFEST_NAME).decode("utf-8"))
            encrypted_aes_key = archive.read(AES_KEY_NAME)
            encrypted_binary = archive.read(PROGRAM_NAME)

        # 1. Desencapsular la clave simétrica AES con la clave privada RSA del cliente
        aes_key = decrypt_key_rsa(client_private_key, encrypted_aes_key)

        # 2. Descifrar el programa y validar el tag de integridad AES-256-GCM
        try:
            plaintext_binary = decrypt_data_AES(encrypted_binary, aes_key)
        except InvalidTag as exc:
            raise InvalidTag("El binario cifrado ha sido alterado o la clave AES" \
            "no corresponde.") from exc

        return plaintext_binary, manifest["metadata"]
