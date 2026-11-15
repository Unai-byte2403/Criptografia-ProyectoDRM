"""
Shared test infrastructure, sandboxed environment management, and dynamic data factories
for the PyVault DRM test suite
"""

import io
import os
import secrets
import tempfile
import unittest
import zipfile
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Dict, Tuple
from unittest.mock import patch
from uuid import uuid4

import config.data_config as data_config
import server.server as server_module
import stores.binary_program_store as prog_store_module
import stores.client_store as client_store_module
import stores.developer_store as dev_store_module
from server.server import Server


class TestDataFactory:
    """ Factory generating unique, non-hardcoded test fixtures per invocation """

    @staticmethod
    def unique_token(length: int = 8) -> str:
        """ Generate a unique alphanumeric token for use in test data """
        return uuid4().hex[:length]

    @classmethod
    def make_password(cls) -> str:
        """  Generate a strong password for use in test data """
        return f"Pw_{secrets.token_urlsafe(12)}!9"

    @classmethod
    def make_user_credentials(cls, role_prefix: str = "user") -> Dict[str, str]:
        """ Generate a unique user credential set for a given role prefix """
        suffix = cls.unique_token()
        return {
            "name": f"{role_prefix.capitalize()}_{suffix}",
            "email": f"{role_prefix}_{suffix}@example.test",
            "password": cls.make_password(),
        }

    @classmethod
    def make_program_spec(cls, extension: str = ".bin") -> Dict[str, Any]:
        """
        Generate a unique program specification with randomized binary payload for testing
        """
        suffix = cls.unique_token()
        return {
            "title": f"Artifact_{suffix}",
            "filename": f"source_{suffix}{extension}",
            "payload": os.urandom(256),
        }


class IsolatedDRMTestCase(unittest.TestCase):
    """
    Base TestCase providing an isolated filesystem sandbox and clean Server singleton
    """

    def setUp(self) -> None:
        self._stack = ExitStack()
        self.addCleanup(self._stack.close)

        temp_dir = self._stack.enter_context(tempfile.TemporaryDirectory())
        self.sandbox_root = Path(temp_dir)
        self.stores_dir = self.sandbox_root / "data" / "stores"
        self.keys_dir = self.sandbox_root / "data" / "keys"
        self.packages_dir = self.sandbox_root / "data" / "packages"
        self.downloads_dir = self.sandbox_root / "downloads"
        self.master_key_path = self.keys_dir / "master.key"

        Server.reset_instance()
        self.addCleanup(Server.reset_instance)

        patches = (
            patch.object(data_config, "CLIENT_KEYS_DIR", self.keys_dir / "clients"),
            patch.object(data_config, "DEVELOPER_KEYS_DIR", self.keys_dir / "developers"),
            patch.object(
                client_store_module,
                "CLIENT_STORE_FILE_PATH",
                self.stores_dir / "clients.json",
            ),
            patch.object(
                dev_store_module,
                "DEVELOPER_STORE_FILE_PATH",
                self.stores_dir / "developers.json",
            ),
            patch.object(
                prog_store_module,
                "BINARY_PROGRAM_STORE_FILE_PATH",
                self.stores_dir / "binary_programs.json",
            ),
            patch.object(
                server_module,
                "MASTER_KEY_FILE_PATH",
                self.master_key_path,
            ),
            patch.object(server_module, "PACKAGES_DIR", self.packages_dir),
            patch.object(server_module, "DEFAULT_DOWNLOADS_DIR", self.downloads_dir),
        )
        for active_patch in patches:
            self._stack.enter_context(active_patch)

        self.server = Server()

    def create_source_file(self, filename: str, payload: bytes) -> Path:
        """ Write a temporary binary artifact inside the test sandbox """
        file_path = self.sandbox_root / filename
        file_path.write_bytes(payload)
        return file_path

    def provision_developer(self) -> Tuple[Any, Dict[str, str]]:
        """ Arrange helper: register and return a fresh developer session and credentials """
        creds = TestDataFactory.make_user_credentials("dev")
        session = self.server.register_developer(
            creds["name"], creds["email"], creds["password"]
        )
        return session, creds

    def provision_client(self) -> Tuple[Any, Dict[str, str]]:
        """ Arrange helper: register and return a fresh client session and credentials """
        creds = TestDataFactory.make_user_credentials("client")
        session = self.server.register_client(
            creds["name"], creds["email"], creds["password"]
        )
        return session, creds

    def provision_published_program(
        self, extension: str = ".bin"
    ) -> Tuple[Any, Dict[str, str], Dict[str, Any], Dict[str, object]]:
        """ Arrange helper: register a developer and publish a single randomized artifact """
        dev_session, dev_creds = self.provision_developer()
        spec = TestDataFactory.make_program_spec(extension=extension)
        source_path = self.create_source_file(spec["filename"], spec["payload"])

        record = self.server.publish_program(
            dev_session=dev_session,
            program_name=spec["title"],
            binary_path=source_path,
            developer_password=dev_creds["password"],
        )
        return dev_session, dev_creds, spec, record

    @staticmethod
    def tamper_zip_entry(vlt_bytes: bytes, target_entry: str, new_content: bytes) -> bytes:
        """ Replace a single entry inside a .vlt ZIP archive without altering other entries """
        out = io.BytesIO()
        with (
            zipfile.ZipFile(io.BytesIO(vlt_bytes), "r") as zin,
            zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zout,
        ):
            for name in zin.namelist():
                content = new_content if name == target_entry else zin.read(name)
                zout.writestr(name, content)
        return out.getvalue()
