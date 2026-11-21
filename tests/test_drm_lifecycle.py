"""
Integration tests covering valid end-to-end DRM workflows through the Server facade
"""

from pathlib import Path

import config.data_config as data_config
from server.server import Server
from tests.base import IsolatedDRMTestCase, TestDataFactory
from users.client import Client
from users.developer import Developer


class TestDRMLifecycle(IsolatedDRMTestCase):
    """ Positive functional and cryptographic integration scenarios """

    def test_server_singleton_and_server_key_initialization(self) -> None:
        """Test that Server enforces Singleton identity and persists a wrapping key pair."""
        second_reference = Server()
        self.assertIs(self.server, second_reference)
        server_private_path, server_public_path = data_config.get_server_key_paths()
        self.assertTrue(server_private_path.exists())
        self.assertTrue(server_public_path.exists())

    def test_developer_and_client_authentication_lifecycle(self) -> None:
        """ Test registration, logout, and subsequent login persistence """
        dev_session, dev_creds = self.provision_developer()
        self.assertTrue(dev_session.is_logged_in())
        original_dev_id = dev_session.user["id"]

        dev_session.logout()
        self.assertFalse(dev_session.is_logged_in())

        reauthenticated = self.server.login_developer(
            dev_creds["email"], dev_creds["password"]
        )
        self.assertEqual(reauthenticated.user["id"], original_dev_id)
        self.assertNotIn("verified", reauthenticated.user)

    def test_password_change_updates_store_and_reencrypts_pem(self) -> None:
        """ Test password rotation re-encrypts the private PEM key on disk """
        dev_session, dev_creds = self.provision_developer()
        new_password = TestDataFactory.make_password()
        spec = TestDataFactory.make_program_spec()
        source_path = self.create_source_file(spec["filename"], spec["payload"])

        dev_session.change_password(dev_creds["password"], new_password)
        developer = Developer.from_session(dev_session)

        # Old password can no longer unlock PEM for signing
        with self.assertRaises(ValueError):
            developer.prepare_package(
                server=self.server,
                binary_path=source_path,
                program_name=spec["title"],
                private_key_password=dev_creds["password"],
            )

        # New password succeeds
        record = developer.prepare_package(
            server=self.server,
            binary_path=source_path,
            program_name=spec["title"],
            private_key_password=new_password,
        )
        self.assertIn("id", record)

    def test_publish_catalog_enrichment_and_multi_client_download(self) -> None:
        """
        Test publishing a signed package and asynchronous downloads by multiple clients
        """
        dev_session, dev_creds, spec, record = self.provision_published_program(
            extension=".py"
        )
        client_a, creds_a = self.provision_client()
        client_b, creds_b = self.provision_client()

        # Developer private listing
        dev_programs = self.server.get_developer_programs(dev_session)
        self.assertEqual(len(dev_programs), 1)
        self.assertEqual(dev_programs[0]["id"], record["id"])

        # Catalog displays developer metadata
        catalog = self.server.list_catalog()
        self.assertEqual(len(catalog), 1)
        self.assertEqual(catalog[0]["developer_name"], dev_creds["name"])
        self.assertNotIn("developer_verified", catalog[0])

        # Asynchronous downloads by two independent clients
        for client_session, client_creds in ((client_a, creds_a), (client_b, creds_b)):
            client_dir = self.downloads_dir / str(client_session.user["id"])
            personalized_vlt, package_record = self.server.prepare_client_package(
                client_session=client_session,
                program_id=str(record["id"]),
                client_public_key=Client.from_session(client_session).get_public_key(),
            )
            client = Client.from_session(client_session)
            vlt_path, binary_path, metadata = client.receive_package(
                personalized_vlt_bytes=personalized_vlt,
                private_key_password=client_creds["password"],
                output_dir=client_dir,
                suggested_name=str(package_record["name"]),
            )
            self.assertTrue(Path(vlt_path).exists())
            self.assertEqual(Path(binary_path).read_bytes(), spec["payload"])
            self.assertEqual(metadata["developer_id"], dev_session.user["id"])

    def test_local_developer_and_client_classes_own_private_key_operations(self) -> None:
        """
        Test that local Developer and Client classes can perform cryptographic operations
        with their own private keys
        """
        dev_session, dev_creds = self.provision_developer()
        client_session, client_creds = self.provision_client()
        developer = Developer.from_session(dev_session)
        client = Client.from_session(client_session)

        spec = TestDataFactory.make_program_spec()
        source_path = self.create_source_file(spec["filename"], spec["payload"])
        record = developer.prepare_package(
            server=self.server,
            binary_path=source_path,
            program_name=spec["title"],
            private_key_password=dev_creds["password"],
        )

        personalized_vlt, package_record = self.server.prepare_client_package(
            client_session=client_session,
            program_id=str(record["id"]),
            client_public_key=client.get_public_key(),
        )
        vlt_path, binary_path, metadata = client.receive_package(
            personalized_vlt_bytes=personalized_vlt,
            private_key_password=client_creds["password"],
            output_dir=self.downloads_dir,
            suggested_name=str(package_record["name"]),
        )

        self.assertTrue(vlt_path.exists())
        self.assertEqual(binary_path.read_bytes(), spec["payload"])
        self.assertEqual(metadata["developer_id"], dev_session.user["id"])
