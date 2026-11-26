"""
This module provides classes and functions for managing user registration, login, and session
management for both clients and developers. It handles user data storage, password hashing,
key generation, and session token management
"""

from copy import deepcopy
from secrets import token_urlsafe
from typing import Callable, Dict, Optional, Type, TypeVar
from uuid import uuid4

from config.data_config import get_client_key_paths, get_developer_key_paths
from stores.client_store import ClientStore
from stores.developer_store import DeveloperStore
from utils.crypto import (
    generate_and_save_rsa_keys,
    hash_data,
    load_public_key,
    public_key_fingerprint,
    reencrypt_private_key,
    verify_password,
)

UserData = Dict[str, object]
ManagerType = TypeVar("ManagerType")


def _register(
    manager_type: Type[ManagerType],
    store_type,
    alt_store_type,
    name: str,
    email: str,
    password: str,
    key_path_helper: Callable[[str], tuple],
) -> ManagerType:
    store = store_type()
    alt_store = alt_store_type()

    if store.search(lambda item: item.get("email") == email) or alt_store.search(
        lambda item: item.get("email") == email
    ):
        raise ValueError("Ya existe una cuenta registrada con ese correo electrónico " \
        "en el sistema.")

    user_id = str(uuid4())

    # Generate asymmetric keys on disk (.pem), protecting the private key with a password
    _, pub_path = generate_and_save_rsa_keys(user_id, password, key_path_helper)
    public_key = load_public_key(pub_path)
    public_key_id = public_key_fingerprint(public_key)

    user = {
        "id": user_id,
        "name": name,
        "email": email,
        "hash_password": hash_data(password),
        "public_key_id": public_key_id,
    }

    store.add(user)
    # No hacemos nada con los tokens, pero serían para identificar y verificar una sesion
    return manager_type(_public_user(user), token_urlsafe(32))


def _login(
    manager_type: Type[ManagerType],
    store_type,
    alt_store_type,
    alt_role_name: str,
    email: str,
    password: str,
) -> ManagerType:
    store = store_type()
    matches = store.search(lambda item: item.get("email") == email)

    if not matches:
        alt_store = alt_store_type()
        # TODO: esto podria ser malo en seguridad, ya que un atacante podria usar esto para saber si un email es de un cliente o desarrollador
        if alt_store.search(lambda item: item.get("email") == email):
            raise ValueError(
                f"Esta cuenta está registrada como {alt_role_name}. "
                "Por favor, inicie sesión desde su menú correspondiente."
            )
        raise ValueError("Correo electrónico o contraseña incorrectos.")

    if not verify_password(password, matches[0]["hash_password"]):
        raise ValueError("Correo electrónico o contraseña incorrectos.")

    return manager_type(_public_user(matches[0]), token_urlsafe(32))

# TODO: preguntar si pasar la password está bien o habria que hasearla en cliente
def _change_password(
    user: Optional[UserData],
    session_token: Optional[str],
    store_type,
    key_path_helper: Callable[[str], tuple],
    current_password: str,
    new_password: str,
) -> None:
    if user is None or session_token is None:
        raise ValueError("El usuario no ha iniciado sesión.")

    store = store_type()
    matches = store.search(lambda item: item.get("id") == user["id"])
    if not matches or not verify_password(
        current_password, matches[0]["hash_password"]
    ):
        raise ValueError("La contraseña actual es incorrecta.")

    updated_user = deepcopy(matches[0])

    # Se obtiene dinámicamente la ruta del archivo .pem según el user_id
    priv_path, _ = key_path_helper(updated_user["id"])
    reencrypt_private_key(priv_path, current_password, new_password)

    updated_user["hash_password"] = hash_data(new_password)
    store.delete(matches[0])
    store.add(updated_user)


# Los managers del servidor no necesitan la contraseña
def _public_user(user: UserData) -> UserData:
    public_user = deepcopy(user)
    public_user.pop("hash_password", None)
    return public_user


class ClientManager:
    """Registration and session manager for clients."""

    def __init__(self, user: UserData, session_token: str) -> None:
        self.user: Optional[UserData] = user
        self.session_token: Optional[str] = session_token

    @classmethod
    def register(cls, name: str, email: str, password: str) -> "ClientManager":
        return _register(
            cls,
            ClientStore,
            DeveloperStore,
            name,
            email,
            password,
            get_client_key_paths,
        )

    @classmethod
    def login(cls, email: str, password: str) -> "ClientManager":
        return _login(
            cls,
            ClientStore,
            DeveloperStore,
            "Desarrollador",
            email,
            password,
        )

    def logout(self) -> None:
        self.session_token = None
        self.user = None

    def change_password(self, current_password: str, new_password: str) -> None:
        _change_password(
            self.user,
            self.session_token,
            ClientStore,
            get_client_key_paths,
            current_password,
            new_password,
        )

    def is_logged_in(self) -> bool:
        return self.session_token is not None


class DeveloperManager:
    """Registration and session manager for developers."""

    def __init__(self, user: UserData, session_token: str) -> None:
        self.user: Optional[UserData] = user
        self.session_token: Optional[str] = session_token

    @classmethod
    def register(cls, name: str, email: str, password: str) -> "DeveloperManager":
        return _register(
            cls,
            DeveloperStore,
            ClientStore,
            name,
            email,
            password,
            get_developer_key_paths,
        )

    @classmethod
    def login(cls, email: str, password: str) -> "DeveloperManager":
        return _login(
            cls,
            DeveloperStore,
            ClientStore,
            "Cliente",
            email,
            password,
        )

    def logout(self) -> None:
        self.session_token = None
        self.user = None

    def change_password(self, current_password: str, new_password: str) -> None:
        _change_password(
            self.user,
            self.session_token,
            DeveloperStore,
            get_developer_key_paths,
            current_password,
            new_password,
        )

    def is_logged_in(self) -> bool:
        return self.session_token is not None
