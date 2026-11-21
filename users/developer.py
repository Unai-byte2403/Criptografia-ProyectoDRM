""" Developer-side publishing and private signing operations """

from pathlib import Path
from typing import Optional
from uuid import uuid4

from config.data_config import get_developer_key_paths
from packages.package import Package
from users.user import User
from utils.crypto import load_private_key, load_public_key


class Developer(User):
    """ Local developer application state and private signing operations """

    def __init__(self, username: str, mail: str, developer_id: str):
        super().__init__(username, mail)
        self.developer_id = developer_id
        self.programs: list[Package] = []

    @classmethod
    def from_session(cls, session) -> "Developer":
        """  Create a Developer instance from a logged-in session """
        if not session.is_logged_in() or session.user is None:
            raise ValueError("Debe iniciar sesión como desarrollador.")
        return cls(
            username=str(session.user["name"]),
            mail=str(session.user["email"]),
            developer_id=str(session.user["id"]),
        )

    def show_info(self) -> str:
        return f"Nombre: {self.username}, Correo: {self.mail}, ID Desarrollador: {self.developer_id}"

    def export_data(self) -> dict:
        data = super().export_data()
        data["developer_id"] = self.developer_id
        return data

    def prepare_package(
        self,
        server,
        binary_path: str | Path,
        program_name: str,
        private_key_password: str,
        output_package_path: Optional[str | Path] = None,
    ) -> dict:
        """ Unlock the signing key locally, then publish the signed package """
        source_file = Path(binary_path)
        if not source_file.exists() or not source_file.is_file():
            raise FileNotFoundError(f"No se encontró el fichero especificado: {binary_path}")

        private_key_path, public_key_path = get_developer_key_paths(self.developer_id)
        private_key = load_private_key(private_key_path, private_key_password)
        public_key = load_public_key(public_key_path)
        server_public_key = server.get_server_public_key()

        clean_name = program_name.strip() or source_file.name
        if source_file.suffix and not Path(clean_name).suffix:
            clean_name = f"{clean_name}{source_file.suffix}"

        binary_id = str(uuid4())
        package = Package(
            binary_id=binary_id,
            name=clean_name,
            developer_id=self.developer_id,
            encrypted_package_path=(
                str(output_package_path) if output_package_path else None
            ),
        )
        package_bytes, _ = package.prepare_base_package(
            binary_path=source_file,
            server_public_key=server_public_key,
            private_key=private_key,
            public_key=public_key,
        )
        record = server.publish_base_package(
            developer_id=self.developer_id,
            package_bytes=package_bytes,
        )
        self.programs.append(Package.from_dict(record))
        return record
