""" This module contains the configuration for data storage paths """

from pathlib import Path
from typing import Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data" / "stores"
KEYS_DIR = PROJECT_ROOT / "data" / "keys"
PACKAGES_DIR = PROJECT_ROOT / "data" / "packages"

CLIENT_STORE_FILE_PATH = DATA_DIR / "clients.json"
DEVELOPER_STORE_FILE_PATH = DATA_DIR / "developers.json"
BINARY_PROGRAM_STORE_FILE_PATH = DATA_DIR / "binary_programs.json"

CLIENT_KEYS_DIR = KEYS_DIR / "clients"
DEVELOPER_KEYS_DIR = KEYS_DIR / "developers"
SERVER_KEYS_DIR = KEYS_DIR / "server"


# HELPER FUNCTIONS: RESOLUCIÓN DINÁMICA DE RUTAS (.PEM)

def get_client_key_paths(user_id: str) -> Tuple[Path, Path]:
    """
    Dynamically returns the tuple (private_key_path, public_key_path) for a client
    """
    priv_path = CLIENT_KEYS_DIR / f"{user_id}_rsa_private.pem"
    pub_path = CLIENT_KEYS_DIR / f"{user_id}_rsa_public.pem"
    return priv_path, pub_path


def get_developer_key_paths(user_id: str) -> Tuple[Path, Path]:
    """
    Dynamically returns the (private_key_path, public_key_path) tuple for a developer
    """
    priv_path = DEVELOPER_KEYS_DIR / f"{user_id}_rsa_private.pem"
    pub_path = DEVELOPER_KEYS_DIR / f"{user_id}_rsa_public.pem"
    return priv_path, pub_path

def get_server_key_paths() -> Tuple[Path, Path]:
    """Return paths for the server RSA wrapping key pair."""
    return (
        SERVER_KEYS_DIR / "rsa_private.pem",
        SERVER_KEYS_DIR / "rsa_public.pem",
    )
