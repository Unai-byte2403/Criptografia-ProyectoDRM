"""
This module implements the central Server class using the Singleton pattern.
It manages the server's master symmetric key, coordinates user sessions via managers,
and orchestrates binary package creation, storage, personalization, and verification
"""

import hmac
import io
import os
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from uuid import uuid4

from cryptography.exceptions import InvalidSignature

from config.data_config import (
    MASTER_KEY_FILE_PATH,
    PACKAGES_DIR,
    PROJECT_ROOT,
    get_client_key_paths,
    get_developer_key_paths,
)
from manager import ClientManager, DeveloperManager
from packages.package import AES_KEY_NAME, Package
from stores.binary_program_store import BinaryProgramStore
from stores.client_store import ClientStore
from stores.developer_store import DeveloperStore
from utils.crypto import (
    create_aes_key,
    decrypt_data_AES,
    load_private_key,
    load_public_key,
)

DEFAULT_DOWNLOADS_DIR = PROJECT_ROOT / "downloads"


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

        self._master_key: bytes = self._load_or_create_master_key()
        PACKAGES_DIR.mkdir(parents=True, exist_ok=True)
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

    @staticmethod
    def _load_or_create_master_key() -> bytes:
        """
        Load the 256-bit master key from disk or generate it with restrictive permissions
        """
        MASTER_KEY_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)

        if MASTER_KEY_FILE_PATH.exists():
            key = MASTER_KEY_FILE_PATH.read_bytes()
            if len(key) != 32:
                raise ValueError(
                    "La clave maestra almacenada tiene una longitud inválida (se esperan 32 bytes)."
                )
            return key

        master_key = create_aes_key()
        MASTER_KEY_FILE_PATH.write_bytes(master_key)
        try:
            os.chmod(MASTER_KEY_FILE_PATH, 0o600)
        except OSError:
            # En sistemas Windows os.chmod tiene soporte limitado sobre permisos POSIX
            pass
        return master_key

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

    def publish_program(
        self,
        dev_session: DeveloperManager,
        program_name: str,
        binary_path: str | Path,
        developer_password: str,
    ) -> Dict[str, object]:
        """ Sign, encrypt, and store a new program package uploaded by a developer """
        if not dev_session.is_logged_in() or dev_session.user is None:
            raise ValueError("Debe iniciar sesión como desarrollador para publicar programas.")

        source_file = Path(binary_path)
        if not source_file.exists() or not source_file.is_file():
            raise FileNotFoundError(f"No se encontró el fichero especificado: {binary_path}")

        clean_name = program_name.strip() or source_file.name
        if source_file.suffix and not Path(clean_name).suffix:
            clean_name = f"{clean_name}{source_file.suffix}"

        developer_id = str(dev_session.user["id"])

        # Desbloquear clave privada RSA del desarrollador para firmar el manifiesto
        priv_path, pub_path = get_developer_key_paths(developer_id)
        dev_private_key = load_private_key(priv_path, developer_password)
        dev_public_key = load_public_key(pub_path)

        binary_id = str(uuid4())
        package_file_path = PACKAGES_DIR / f"{binary_id}.vlt"

        package = Package(
            binary_id=binary_id,
            name=clean_name,
            developer_id=developer_id,
            encrypted_package_path=str(package_file_path),
        )

        # Cifra el binario con AES-256-GCM, envuelve la clave AES con master_key y firma con RSA-PSS
        package.prepare_package(
            binary_path=source_file,
            master_key=self._master_key,
            private_key=dev_private_key,
            public_key=dev_public_key,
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

    def download_and_verify_program(
        self,
        client_session: ClientManager,
        program_id: str,
        client_password: str,
        output_dir: Optional[str | Path] = None,
    ) -> Tuple[Path, Path, dict]:
        """
        Personalize a .vlt package for the client, verify signature/integrity, and decrypt
        the binary
        """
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

        # 1. Verificar firma e integridad del paquete base en disco y consistencia con el catálogo
        base_package_bytes = base_pkg_path.read_bytes()
        _, dev_pub_path = get_developer_key_paths(package.developer_id)
        trusted_dev_public_key = load_public_key(dev_pub_path)

        if not Package.verify_package(
            base_package_bytes, trusted_public_key=trusted_dev_public_key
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

        # 2. El servidor desenvuelve temporalmente en RAM la clave AES usando su master_key
        ephemeral_aes_key = decrypt_data_AES(
            package.encrypted_aes_key, self._master_key
        )

        # 3. Personaliza el paquete .vlt encapsulando la clave AES con la pública RSA del cliente
        client_id = str(client_session.user["id"])
        client_priv_path, client_pub_path = get_client_key_paths(client_id)
        client_public_key = load_public_key(client_pub_path)

        personalized_vlt_bytes = Package.build_client_package(
            base_package_bytes=base_package_bytes,
            aes_key=ephemeral_aes_key,
            client_public_key=client_public_key,
        )

        # 4. Verificación y descifrado en el lado del cliente usando su privada RSA y la
        # pública del autor
        client_private_key = load_private_key(client_priv_path, client_password)
        plaintext_binary, metadata = Package.extract_and_decrypt_program(
            package_bytes=personalized_vlt_bytes,
            client_private_key=client_private_key,
            trusted_public_key=trusted_dev_public_key,
        )

        # 5. Guardar tanto el paquete .vlt recibido como el binario ya verificado y descifrado
        target_dir = Path(output_dir) if output_dir else DEFAULT_DOWNLOADS_DIR
        target_dir.mkdir(parents=True, exist_ok=True)

        safe_filename = Path(package.name).name
        vlt_output_path = target_dir / f"{Path(safe_filename).stem}_{package.binary_id[:8]}.vlt"
        binary_output_path = target_dir / safe_filename

        vlt_output_path.write_bytes(personalized_vlt_bytes)
        binary_output_path.write_bytes(plaintext_binary)

        return vlt_output_path, binary_output_path, metadata
