""" Client-side receiving and local decryption operations """

from pathlib import Path
from typing import Optional

from config.data_config import get_client_key_paths
from packages.package import Package
from users.user import User
from utils.crypto import load_private_key, load_public_key


class Client(User):
    """ Local client application state and private-key operations """

    def __init__(self, username: str, mail: str, client_id: str):
        super().__init__(username, mail)
        self.client_id = client_id

    @classmethod
    def from_session(cls, session) -> "Client":
        """  Create a Client instance from a logged-in session """
        if not session.is_logged_in() or session.user is None:
            raise ValueError("Debe iniciar sesión como cliente.")
        return cls(
            username=str(session.user["name"]),
            mail=str(session.user["email"]),
            client_id=str(session.user["id"]),
        )

    def show_info(self):
        return f"Nombre: {self.username}, Correo: {self.mail}, ID Cliente: {self.client_id}"

    def export_data(self):
        data = super().export_data()
        data["client_id"] = self.client_id
        return data

    def get_public_key(self):
        """ Load this client's own public key locally """
        _, public_key_path = get_client_key_paths(self.client_id)
        return load_public_key(public_key_path)

    def receive_package(
        self,
        personalized_vlt_bytes: bytes,
        private_key_password: str,
        output_dir: Optional[str | Path] = None,
        suggested_name: str = "download.bin",
    ) -> tuple[Path, Path, dict]:
        """ Verify and decrypt a personalized package on the client side """
        private_key_path, _ = get_client_key_paths(self.client_id)
        private_key = load_private_key(private_key_path, private_key_password)
        plaintext, metadata = Package.extract_and_decrypt_program(
            package_bytes=personalized_vlt_bytes,
            client_private_key=private_key,
        )

        target_dir = Path(output_dir) if output_dir else Path("downloads")
        target_dir.mkdir(parents=True, exist_ok=True)

        safe_name = Path(suggested_name).name
        vlt_path = target_dir / f"{Path(safe_name).stem}.vlt"
        binary_path = target_dir / safe_name
        vlt_path.write_bytes(personalized_vlt_bytes)
        binary_path.write_bytes(plaintext)
        return vlt_path, binary_path, metadata
