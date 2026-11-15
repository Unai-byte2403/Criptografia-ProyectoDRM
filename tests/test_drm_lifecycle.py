"""
Integration tests covering valid end-to-end DRM workflows through the Server facade
"""

from pathlib import Path

from server.server import Server
from tests.base import IsolatedDRMTestCase, TestDataFactory


class TestDRMLifecycle(IsolatedDRMTestCase):
    """ Positive functional and cryptographic integration scenarios """

    def test_server_singleton_and_master_key_initialization(self) -> None:
        """ Test that Server enforces Singleton identity and persists a 256-bit master key """
        second_reference = Server()
        self.assertIs(self.server, second_reference)
        self.assertTrue(self.master_key_path.exists())
        self.assertEqual(self.master_key_path.stat().st_size, 32)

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
        self.assertTrue(reauthenticated.user["verified"])

    def test_password_change_updates_store_and_reencrypts_pem(self) -> None:
        """ Test password rotation re-encrypts the private PEM key on disk """
        dev_session, dev_creds = self.provision_developer()
        new_password = TestDataFactory.make_password()
        spec = TestDataFactory.make_program_spec()
        source_path = self.create_source_file(spec["filename"], spec["payload"])

        dev_session.change_password(dev_creds["password"], new_password)

        # Old password can no longer unlock PEM for signing
        with self.assertRaises(ValueError):
            self.server.publish_program(
                dev_session, spec["title"], source_path, dev_creds["password"]
            )

        # New password succeeds
        record = self.server.publish_program(
            dev_session, spec["title"], source_path, new_password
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

        # Catalog displays verified developer metadata
        catalog = self.server.list_catalog()
        self.assertEqual(len(catalog), 1)
        self.assertEqual(catalog[0]["developer_name"], dev_creds["name"])
        self.assertTrue(catalog[0]["developer_verified"])

        # Asynchronous downloads by two independent clients
        for client_session, client_creds in ((client_a, creds_a), (client_b, creds_b)):
            client_dir = self.downloads_dir / str(client_session.user["id"])
            vlt_path, binary_path, metadata = self.server.download_and_verify_program(
                client_session=client_session,
                program_id=str(record["id"]),
                client_password=client_creds["password"],
                output_dir=client_dir,
            )
            self.assertTrue(Path(vlt_path).exists())
            self.assertEqual(Path(binary_path).read_bytes(), spec["payload"])
            self.assertEqual(metadata["developer_id"], dev_session.user["id"])
