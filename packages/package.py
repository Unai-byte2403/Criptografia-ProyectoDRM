import hashlib
import hmac
import io
import json
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from utils.crypto import (
    encrypt_data_AES,
    encrypt_data_with_aes_key,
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
    def __init__(
        self,
        binary_id,
        name,
        developer_id,
        encrypted_package_path=None,
        encrypted_aes_key=None,
    ):
        self.binary_id = binary_id
        self.name = name
        self.developer_id = developer_id
        self.encrypted_package_path = encrypted_package_path
        self.encrypted_aes_key = encrypted_aes_key

    def to_dict(self):
        return {
            "id": self.binary_id,
            "name": self.name,
            "developer_id": self.developer_id,
            "encrypted_package_path": self.encrypted_package_path,
            "encrypted_aes_key": self.encrypted_aes_key,
        }

    def _encrypt_binary(self, binary_path):
        try:
            binary_data = Path(binary_path).read_bytes()
        except OSError as error:
            raise ValueError(f"Error reading binary file: {error}") from error

        nonce, encrypted_data, key = encrypt_data_AES(binary_data)
        return nonce + encrypted_data, key

    def _encrypt_aes_key(self, aes_key_for_encryption, master_key):
        nonce, encrypted_data = encrypt_data_with_aes_key(
            aes_key_for_encryption, master_key
        )
        self.encrypted_aes_key = nonce + encrypted_data

    def _create_manifest(self, encrypted_binary, private_key, public_key):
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

        files = {
            PROGRAM_NAME: _sha256(encrypted_binary),
            AES_KEY_NAME: _sha256(self.encrypted_aes_key),
            PUBLIC_KEY_NAME: _sha256(public_key_bytes),
        }
        return {
            "format": "drm-package-1",
            "metadata": {
                "binary_id": self.binary_id,
                "name": self.name,
                "developer_id": self.developer_id,
            },
            "encryption": {
                "program": "AES-256-GCM",
                "aes_key": "AES-256-GCM",
            },
            "signature": {
                "algorithm": "RSA-PSS-SHA256",
                "public_key": PUBLIC_KEY_NAME,
                "key_id": _sha256(public_key_der),
            },
            "files": files,
        }, public_key_bytes

    def prepare_package(self, binary_path, master_key, private_key, public_key):
        """Create a signed ZIP package and return ``(package_bytes, signature)``.

        The RSA signature covers the canonical manifest. The manifest contains
        metadata and hashes for the encrypted binary, encrypted AES key, and
        the supplied sender public key.
        """
        encrypted_binary, aes_key_for_encryption = self._encrypt_binary(binary_path)
        self._encrypt_aes_key(aes_key_for_encryption, master_key)

        manifest, public_key_bytes = self._create_manifest(
            encrypted_binary, private_key, public_key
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
                Path(self.encrypted_package_path).write_bytes(package_bytes)
            except OSError as error:
                raise ValueError(f"Error writing package: {error}") from error

        return package_bytes, signature

    @staticmethod
    def verify_package(package_bytes, trusted_public_key=None):
        """Verify the manifest signature and all hashes in a package.

        If ``trusted_public_key`` is omitted, the public key bundled in the
        package is used. For authenticity, callers should provide a trusted
        developer key or compare the returned key ID with a trusted value.
        """
        with zipfile.ZipFile(io.BytesIO(package_bytes)) as archive:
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
