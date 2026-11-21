"""
This module implements the central Server class using the Singleton pattern.
It manages the server's master symmetric key, coordinates user sessions via managers,
and orchestrates binary package creation, storage, personalization, and verification
"""

import hmac
import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from config.data_config import (
    PACKAGES_DIR,
    get_server_key_paths,
)
from manager import ClientManager, DeveloperManager
from packages.package import AES_KEY_NAME, PUBLIC_KEY_NAME, Package
from stores.binary_program_store import BinaryProgramStore
from stores.client_store import ClientStore
from stores.developer_store import DeveloperStore
from utils.crypto import (
    decrypt_key_rsa,
    generate_and_save_server_keys,
    load_public_key,
    public_key_fingerprint,
)

class Server:
    """ Singleton server coordinating authentication, master key, and DRM packages """

    _instance: Optional["Server"] = None
    _initialized: bool = False

    def __new__(cls) -> "Server":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return

        PACKAGES_DIR.mkdir(parents=True, exist_ok=True)
        self._server_private_key_path, self._server_public_key_path = (
            get_server_key_paths()
        )
        if not (
            self._server_private_key_path.exists()
            and self._server_public_key_path.exists()
        ):
            generate_and_save_server_keys(
                self._server_private_key_path,
                self._server_public_key_path,
            )
        self._initialized = True

    @classmethod
    def reset_instance(cls) -> None:
        """Reset the Singleton instance state (intended for test isolation)."""
        cls._instance = None
        cls._initialized = False

    @property
    def client_store(self) -> ClientStore:
        """ Return a fresh ClientStore instance synchronized with disk """
        return ClientStore()

    @property
    def developer_store(self) -> DeveloperStore:
        """ Return a fresh DeveloperStore instance synchronized with disk """
        return DeveloperStore()

    @property
    def program_store(self) -> BinaryProgramStore:
        """ Return a fresh BinaryProgramStore instance synchronized with disk """
        return BinaryProgramStore()


    # 1. GESTIÓN DE USUARIOS Y SESIONES (Intermediario con manager.py)

    def register_client(self, name: str, email: str, password: str) -> ClientManager:
        """
        Register a new client and return a ClientManager instance for session management
        """
        return ClientManager.register(name, email, password)

    def login_client(self, email: str, password: str) -> ClientManager:
        """
        Log in an existing client and return a ClientManager instance for session
        management
        """
        return ClientManager.login(email, password)

    def register_developer(self, name: str, email: str, password: str) -> DeveloperManager:
        """
        Register a new developer and return a DeveloperManager instance for session
        management
        """
        return DeveloperManager.register(name, email, password)

    def login_developer(self, email: str, password: str) -> DeveloperManager:
        """
        Return a DeveloperManager instance for an authenticated developer session
        """
        return DeveloperManager.login(email, password)

    # 2. OPERACIONES DEL DESARROLLADOR (Publicación y consulta propia)

    def get_server_public_key(self):
        """Return this server's public RSA wrapping key."""
        return load_public_key(self._server_public_key_path)

    def publish_base_package(
        self,
        developer_id: str,
        package_bytes: bytes,
    ) -> Dict[str, object]:
        """Verify and store a developer-signed base package."""
        with zipfile.ZipFile(io.BytesIO(package_bytes), "r") as archive:
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            bundled_developer_key = serialization.load_pem_public_key(
                archive.read(PUBLIC_KEY_NAME)
            )

        developer_public_key = bundled_developer_key
        if not Package.verify_package(
            package_bytes, trusted_public_key=developer_public_key
        ):
            raise InvalidSignature(
                "El paquete base no tiene una firma válida del desarrollador."
            )

        server_public_key = load_public_key(self._server_public_key_path)
        server_public_key_der = server_public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        developer_record = self.developer_store.search(
            lambda item: item.get("id") == developer_id
        )
        if not developer_record:
            raise ValueError("El desarrollador no existe.")
        developer_public_key_id = public_key_fingerprint(developer_public_key)
        if developer_record[0].get("public_key_id") != developer_public_key_id:
            raise ValueError("La clave pública del paquete no corresponde al desarrollador.")

        with zipfile.ZipFile(io.BytesIO(package_bytes), "r") as archive:
            wrapped_aes_key = archive.read(AES_KEY_NAME)

        if manifest["metadata"]["developer_id"] != developer_id:
            raise ValueError("El desarrollador del manifiesto no coincide con la sesión.")

        expected_server_key_id = hashlib.sha256(server_public_key_der).hexdigest()
        if manifest["encryption"].get("server_key_id") != expected_server_key_id:
            raise ValueError("La clave AES no está encapsulada para este servidor.")

        package_file_path = PACKAGES_DIR / f"{manifest['metadata']['binary_id']}.vlt"
        package_file_path.write_bytes(package_bytes)
        package = Package(
            binary_id=str(manifest["metadata"]["binary_id"]),
            name=str(manifest["metadata"]["name"]),
            developer_id=developer_id,
            encrypted_package_path=str(package_file_path),
            encrypted_aes_key=wrapped_aes_key,
        )
        record = package.to_dict()
        self.program_store.add(record)
        return record

    def get_developer_programs(
        self, dev_session: DeveloperManager
    ) -> List[Dict[str, object]]:
        """
        Return all programs uploaded by the authenticated developer (without download
        tracking)
        """
        if not dev_session.is_logged_in() or dev_session.user is None:
            raise ValueError("Debe iniciar sesión como desarrollador.")

        developer_id = str(dev_session.user["id"])
        return self.program_store.search(
            lambda item: item.get("developer_id") == developer_id
        )

    # 3. OPERACIONES DEL CLIENTE (Catálogo y descarga verificada)

    def list_catalog(self) -> List[Dict[str, object]]:
        """
        List all available programs enriched with developer name and verification status
        """
        programs = self.program_store.search(lambda _: True)
        developers = self.developer_store.search(lambda _: True)
        dev_index = {dev["id"]: dev for dev in developers}

        catalog: List[Dict[str, object]] = []
        for prog in programs:
            dev_info = dev_index.get(prog["developer_id"], {})
            catalog.append(
                {
                    "id": prog["id"],
                    "name": prog["name"],
                    "developer_id": prog["developer_id"],
                    "developer_name": dev_info.get("name", "Desarrollador desconocido"),
                    "developer_verified": bool(dev_info.get("verified", False)),
                }
            )
        return catalog

    def prepare_client_package(
        self,
        client_session: ClientManager,
        program_id: str,
        client_public_key,
    ) -> Tuple[bytes, Dict[str, object]]:
        """Authorize and personalize a package without accessing client private keys."""
        if not client_session.is_logged_in() or client_session.user is None:
            raise ValueError("Debe iniciar sesión como cliente para descargar programas.")

        matches = self.program_store.search(lambda item: item.get("id") == program_id)
        if not matches:
            raise ValueError("El programa solicitado no existe en el catálogo.")

        package = Package.from_dict(matches[0])
        if not package.encrypted_package_path or not package.encrypted_aes_key:
            raise ValueError("El registro del programa está incompleto o dañado.")

        base_pkg_path = Path(package.encrypted_package_path)
        if not base_pkg_path.exists():
            raise FileNotFoundError(
                f"No se encontró el paquete cifrado en el servidor: {base_pkg_path}"
            )

        base_package_bytes = base_pkg_path.read_bytes()
        if not Package.verify_package(
            base_package_bytes
        ):
            raise InvalidSignature(
                "El paquete base almacenado en el servidor ha sido alterado."
            )

        with zipfile.ZipFile(io.BytesIO(base_package_bytes), "r") as archive:
            stored_zip_aes_key = archive.read(AES_KEY_NAME)
        if not hmac.compare_digest(stored_zip_aes_key, package.encrypted_aes_key):
            raise ValueError(
                "La clave envuelta del paquete en disco no coincide con el registro del catálogo."
            )

        server_public_key = load_public_key(self._server_public_key_path)
        server_public_key_der = server_public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        with zipfile.ZipFile(io.BytesIO(base_package_bytes), "r") as archive:
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
        if manifest["encryption"].get("server_key_id") != hashlib.sha256(
            server_public_key_der
        ).hexdigest():
            raise ValueError("La clave AES no está encapsulada para este servidor.")

        server_private_key = serialization.load_pem_private_key(
            self._server_private_key_path.read_bytes(),
            password=None,
        )
        ephemeral_aes_key = decrypt_key_rsa(
            server_private_key,
            package.encrypted_aes_key,
        )

        personalized_vlt_bytes = Package.build_client_package(
            base_package_bytes=base_package_bytes,
            aes_key=ephemeral_aes_key,
            client_public_key=client_public_key,
        )
        return personalized_vlt_bytes, matches[0]

