"""
Adversarial and negative boundary tests validating tamper detection, key isolation,
and authentication enforcement
"""

import base64
import io
import json
import os
import zipfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag

import config.data_config as data_config
from packages.package import (
    AES_KEY_NAME,
    MANIFEST_NAME,
    PROGRAM_NAME,
    SIGNATURE_NAME,
    Package,
)
from tests.base import IsolatedDRMTestCase, TestDataFactory
from users.client import Client
from users.developer import Developer
from utils.crypto import decrypt_data_AES, load_private_key, load_public_key


class TestDRMSecurityBoundaries(IsolatedDRMTestCase):
    """Negative security tests verifying cryptographic defenses against attacks."""

    def test_rejects_invalid_credentials_duplicate_emails_and_cross_role_login(self) -> None:
        """
        Test that the server rejects invalid credentials, duplicate emails, and cross-role
        login attempts
        """
        _, dev_creds = self.provision_developer()
        _, client_creds = self.provision_client()
        wrong_password = TestDataFactory.make_password()

        # Wrong password
        with self.assertRaises(ValueError):
            self.server.login_client(client_creds["email"], wrong_password)

        # Cross-role login attempt
        with self.assertRaises(ValueError):
            self.server.login_client(dev_creds["email"], dev_creds["password"])

        # Duplicate email registration across roles
        with self.assertRaises(ValueError):
            self.server.register_client(
                TestDataFactory.make_user_credentials()["name"],
                dev_creds["email"],
                TestDataFactory.make_password(),
            )

    def test_rejects_wrong_password_when_unlocking_pem_keys(self) -> None:
        """
        Test that the server rejects wrong passwords when unlocking PEM keys for
        signing or decryption
        """
        dev_session, _, spec, record = self.provision_published_program()
        client_session, _ = self.provision_client()
        source_path = self.create_source_file(spec["filename"], spec["payload"])
        wrong_password = TestDataFactory.make_password()

        with self.assertRaises(ValueError):
            Developer.from_session(dev_session).prepare_package(
                server=self.server,
                program_name=spec["title"],
                binary_path=source_path,
                private_key_password=wrong_password,
            )

        personalized_vlt, package_record = self.server.prepare_client_package(
            client_session=client_session,
            program_id=str(record["id"]),
            client_public_key=Client.from_session(client_session).get_public_key(),
        )
        with self.assertRaises(ValueError):
            Client.from_session(client_session).receive_package(
                personalized_vlt_bytes=personalized_vlt,
                private_key_password=wrong_password,
                output_dir=self.downloads_dir,
                suggested_name=str(package_record["name"]),
            )

    def test_client_cannot_decrypt_vlt_personalized_for_another_client(self) -> None:
        """
        Test that a client cannot decrypt a VLT package personalized for another
        client
        """
        dev_session, _, _, record = self.provision_published_program()
        authorized_client, auth_creds = self.provision_client()
        unauthorized_client, unauth_creds = self.provision_client()

        personalized_vlt, package_record = self.server.prepare_client_package(
            client_session=authorized_client,
            program_id=str(record["id"]),
            client_public_key=Client.from_session(authorized_client).get_public_key(),
        )

        unauth_priv_path, _ = data_config.get_client_key_paths(
            str(unauthorized_client.user["id"])
        )
        _, dev_pub_path = data_config.get_developer_key_paths(
            str(dev_session.user["id"])
        )

        with self.assertRaises(ValueError):
            Package.extract_and_decrypt_program(
                package_bytes=personalized_vlt,
                client_private_key=load_private_key(
                    unauth_priv_path, unauth_creds["password"]
                ),
                trusted_public_key=load_public_key(dev_pub_path),
            )

    def test_detects_ciphertext_bit_flip_in_encrypted_program(self) -> None:
        """
        Test that tampering with the encrypted program binary is detected by AES-GCM
        """
        dev_session, _, _, record = self.provision_published_program()
        client_session, client_creds = self.provision_client()

        vlt_bytes, _ = self.server.prepare_client_package(
            client_session=client_session,
            program_id=str(record["id"]),
            client_public_key=Client.from_session(client_session).get_public_key(),
        )

        with zipfile.ZipFile(io.BytesIO(vlt_bytes), "r") as archive:
            encrypted_bin = bytearray(archive.read(PROGRAM_NAME))

        encrypted_bin[-8] ^= 0xFF
        tampered_vlt = self.tamper_zip_entry(
            vlt_bytes, PROGRAM_NAME, bytes(encrypted_bin)
        )

        _, dev_pub_path = data_config.get_developer_key_paths(
            str(dev_session.user["id"])
        )
        client_priv_path, _ = data_config.get_client_key_paths(
            str(client_session.user["id"])
        )
        dev_public_key = load_public_key(dev_pub_path)
        client_private_key = load_private_key(
            client_priv_path, client_creds["password"]
        )

        self.assertFalse(
            Package.verify_package(tampered_vlt, trusted_public_key=dev_public_key)
        )
        with self.assertRaises(InvalidSignature):
            Package.extract_and_decrypt_program(
                tampered_vlt, client_private_key, trusted_public_key=dev_public_key
            )

        with self.assertRaises(InvalidTag):
            decrypt_data_AES(bytes(encrypted_bin), os.urandom(32))

    def test_detects_manifest_metadata_tampering_and_corrupted_signature(self) -> None:
        """
        Test that tampering with the manifest or signature is detected by RSA-PSS
        verification
        """
        dev_session, _, _, record = self.provision_published_program()
        client_session, client_creds = self.provision_client()

        vlt_bytes, _ = self.server.prepare_client_package(
            client_session=client_session,
            program_id=str(record["id"]),
            client_public_key=Client.from_session(client_session).get_public_key(),
        )

        _, dev_pub_path = data_config.get_developer_key_paths(
            str(dev_session.user["id"])
        )
        dev_public_key = load_public_key(dev_pub_path)

        with zipfile.ZipFile(io.BytesIO(vlt_bytes), "r") as archive:
            manifest = json.loads(archive.read(MANIFEST_NAME).decode("utf-8"))
            signature = bytearray(archive.read(SIGNATURE_NAME))

        # Tamper manifest metadata
        manifest["metadata"]["name"] = f"Tampered_{TestDataFactory.unique_token()}.bin"
        tampered_manifest = json.dumps(
            manifest, ensure_ascii=True, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        vlt_bad_manifest = self.tamper_zip_entry(
            vlt_bytes, MANIFEST_NAME, tampered_manifest
        )
        self.assertFalse(
            Package.verify_package(vlt_bad_manifest, trusted_public_key=dev_public_key)
        )

        # Corrupt RSA-PSS signature bytes
        signature[0] ^= 0x01
        vlt_bad_sig = self.tamper_zip_entry(
            vlt_bytes, SIGNATURE_NAME, bytes(signature)
        )
        self.assertFalse(
            Package.verify_package(vlt_bad_sig, trusted_public_key=dev_public_key)
        )

    def test_rejects_developer_impersonation_with_rogue_keypair(self) -> None:
        """
        Test that a malicious developer cannot impersonate another developer by
        forging a package
        """
        victim_dev, _, _, record = self.provision_published_program()
        attacker_dev, attacker_creds = self.provision_developer()

        rogue_spec = TestDataFactory.make_program_spec()
        rogue_source = self.create_source_file(
            rogue_spec["filename"], rogue_spec["payload"]
        )
        attacker_priv_path, attacker_pub_path = data_config.get_developer_key_paths(
            str(attacker_dev.user["id"])
        )

        forged_package = Package(
            binary_id=str(record["id"]),
            name=rogue_spec["title"],
            developer_id=str(victim_dev.user["id"]),
        )
        _, server_pub_path = data_config.get_server_key_paths()
        forged_vlt_bytes, _ = forged_package.prepare_base_package(
            binary_path=rogue_source,
            server_public_key=load_public_key(server_pub_path),
            private_key=load_private_key(
                attacker_priv_path, attacker_creds["password"]
            ),
            public_key=load_public_key(attacker_pub_path),
        )

        _, victim_pub_path = data_config.get_developer_key_paths(
            str(victim_dev.user["id"])
        )
        self.assertFalse(
            Package.verify_package(
                forged_vlt_bytes, trusted_public_key=load_public_key(victim_pub_path)
            )
        )

    def test_rejects_corrupted_server_side_package_on_download(self) -> None:
        """
        Test that the server rejects corrupted packages or store records on download
        """
        _, _, _, record = self.provision_published_program()
        client_session, client_creds = self.provision_client()

        server_vlt_path = Path(str(record["encrypted_package_path"]))
        original_vlt_bytes = server_vlt_path.read_bytes()

        # Vector 1: Desincronización entre encrypted-aes-key.bin del ZIP y binary_programs.json
        with self.subTest(vector="desynced_zip_aes_key"):
            corrupted_key_vlt = self.tamper_zip_entry(
                original_vlt_bytes, AES_KEY_NAME, os.urandom(32)
            )
            server_vlt_path.write_bytes(corrupted_key_vlt)
            with self.assertRaises(InvalidSignature):
                self.server.prepare_client_package(
                    client_session=client_session,
                    program_id=str(record["id"]),
                    client_public_key=Client.from_session(client_session).get_public_key(),
                )

        # Vector 2: Alteración de encrypted-program.bin en el .vlt almacenado en el servidor
        with self.subTest(vector="tampered_zip_binary"):
            corrupted_bin_vlt = self.tamper_zip_entry(
                original_vlt_bytes, PROGRAM_NAME, os.urandom(64)
            )
            server_vlt_path.write_bytes(corrupted_bin_vlt)
            with self.assertRaises(InvalidSignature):
                self.server.prepare_client_package(
                    client_session=client_session,
                    program_id=str(record["id"]),
                    client_public_key=Client.from_session(client_session).get_public_key(),
                )

        # Vector 3: Clave AES envuelta manipulada consistentemente en ZIP y JSON (falla tag GCM)
        with self.subTest(vector="corrupted_wrapped_aes_key_gcm_tag"):
            forged_wrapped_key = os.urandom(60)
            server_vlt_path.write_bytes(
                self.tamper_zip_entry(
                    original_vlt_bytes, AES_KEY_NAME, forged_wrapped_key
                )
            )
            store = self.server.program_store
            stored_record = store.search(
                lambda item: item.get("id") == record["id"]
            )[0]
            store.delete(stored_record)
            stored_record["encrypted_aes_key"] = base64.b64encode(
                forged_wrapped_key
            ).decode("utf-8")
            store.add(stored_record)

            with self.assertRaises(InvalidSignature):
                self.server.prepare_client_package(
                    client_session=client_session,
                    program_id=str(record["id"]),
                    client_public_key=Client.from_session(client_session).get_public_key(),
                )
