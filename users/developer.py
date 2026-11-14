"""
This module defines the Developer class, which inherits from the User class. The Developer
class represents a developer user with additional attributes and methods specific to
developers
"""

from pathlib import Path
from typing import Optional, Tuple
from uuid import uuid4

from packages.package import Package
from users.user import User

class Developer(User):
    """ This class represents a developer user, inheriting from the User class. It includes
    additional
    """
    def __init__(self, username: str, mail: str, developer_id: str):
        super().__init__(username, mail)
        self.developer_id = developer_id
        self.programs: list[Package] = []

    def show_info(self) -> str:
        return f"Nombre: {self.username}, Correo: {self.mail}, ID Desarrollador: {self.developer_id}"

    def export_data(self) -> dict:
        data = super().export_data()
        data["developer_id"] = self.developer_id
        return data

    def add_program(
        self,
        name: str,
        binary_path: str | Path,
        master_key: bytes,
        private_key,
        public_key,
        output_package_path: Optional[str] = None,
    ) -> Tuple[Package, bytes]:
        """ Crea y firma el paquete .vlt del programa usando la API pública de Package """
        binary_id = str(uuid4())
        program = Package(
            binary_id=binary_id,
            name=name,
            developer_id=self.developer_id,
            encrypted_package_path=output_package_path,
        )
        package_bytes, _ = program.prepare_package(
            binary_path=binary_path,
            master_key=master_key,
            private_key=private_key,
            public_key=public_key,
        )
        self.programs.append(program)
        return program, package_bytes
