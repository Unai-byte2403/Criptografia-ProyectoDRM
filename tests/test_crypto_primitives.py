"""
Unit tests for low-level cryptographic primitives in utils/crypto.py
"""

import os
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

from tests.base import TestDataFactory
from utils.crypto import (
    create_aes_key,
    decrypt_data_AES,
    decrypt_key_rsa,
    encrypt_data_AES,
    encrypt_key_rsa,
    generate_and_save_rsa_keys,
    hash_data,
    load_private_key,
    load_public_key,
    reencrypt_private_key,
    sign_data,
    verify_password,
    verify_signature,
)


class TestCryptoPrimitives(unittest.TestCase):
    """ Unit tests verifying cryptographic guarantees of standalone primitives """

    def test_password_hashing_uses_unique_salts_and_verifies_correctly(self) -> None:
        """
        Test that password hashing produces unique digests for the same password and
        verifies correctly
        """
        password = TestDataFactory.make_password()
        wrong_password = TestDataFactory.make_password()

        digest_a = hash_data(password)
        digest_b = hash_data(password)

        self.assertNotEqual(digest_a, digest_b)
        self.assertTrue(verify_password(password, digest_a))
        self.assertFalse(verify_password(wrong_password, digest_a))

    def test_aes_gcm_roundtrip_and_authentication_tag_integrity(self) -> None:
        """
        Test that AES-GCM encryption/decryption roundtrips correctly and detects
        tampering
        """
        plaintext = os.urandom(512)
        nonce, ciphertext, aes_key = encrypt_data_AES(plaintext)
        sealed = nonce + ciphertext

        recovered = decrypt_data_AES(sealed, aes_key)
        self.assertEqual(recovered, plaintext)

        corrupted = bytearray(sealed)
        corrupted[-1] ^= 0xFF
        with self.assertRaises(InvalidTag):
            decrypt_data_AES(bytes(corrupted), aes_key)

    def test_rsa_oaep_key_encapsulation_and_pss_signature(self) -> None:
        """ 
        Test RSA key generation, saving/loading, OAEP key wrapping, and PSS signing
        """
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            password = TestDataFactory.make_password()
            user_id = TestDataFactory.unique_token(16)

            def path_resolver(uid: str):
                return base / f"{uid}_priv.pem", base / f"{uid}_pub.pem"

            priv_path, pub_path = generate_and_save_rsa_keys(
                user_id, password, key_path_helper=path_resolver
            )
            private_key = load_private_key(priv_path, password)
            public_key = load_public_key(pub_path)

            # RSA-OAEP wrap/unwrap
            session_key = create_aes_key()
            wrapped_key = encrypt_key_rsa(public_key, session_key)
            self.assertEqual(decrypt_key_rsa(private_key, wrapped_key), session_key)

            # RSA-PSS sign/verify
            message = os.urandom(128)
            signature = sign_data(private_key, message)
            self.assertTrue(verify_signature(public_key, signature, message))
            self.assertFalse(verify_signature(public_key, signature, message + b"\x00"))

    def test_private_key_reencryption_rotates_password_cleanly(self) -> None:
        """
        Test that re-encrypting a private key with a new password works and invalidates
        the old password
        """
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old_pw = TestDataFactory.make_password()
            new_pw = TestDataFactory.make_password()
            user_id = TestDataFactory.unique_token(16)

            def path_resolver(uid: str):
                return base / f"{uid}_priv.pem", base / f"{uid}_pub.pem"

            priv_path, _ = generate_and_save_rsa_keys(
                user_id, old_pw, key_path_helper=path_resolver
            )
            reencrypt_private_key(priv_path, old_pw, new_pw)

            with self.assertRaises(ValueError):
                load_private_key(priv_path, old_pw)

            unlocked_key = load_private_key(priv_path, new_pw)
            self.assertIsNotNone(unlocked_key)
