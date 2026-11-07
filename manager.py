from copy import deepcopy
from secrets import token_urlsafe
from typing import Dict, Optional, Type, TypeVar
from uuid import uuid4

from utils.crypto import hash_password, verify_password
from stores.client_store import ClientStore
from stores.developer_store import DeveloperStore


UserData = Dict[str, object]
ManagerType = TypeVar("ManagerType")


def _register(
	manager_type: Type[ManagerType],
	store_type,
	name: str,
	email: str,
	password: str,
) -> ManagerType:
	store = store_type()
	if store.search(lambda item: item.get("email") == email):
		raise ValueError("A user with that email already exists")

	user = {
		"id": str(uuid4()),
		"name": name,
		"email": email,
		"hash_password": hash_password(password),
	}
	store.add(user)
	return manager_type(_public_user(user), token_urlsafe(32))


def _login(
	manager_type: Type[ManagerType],
	store_type,
	email: str,
	password: str,
) -> ManagerType:
	store = store_type()
	matches = store.search(lambda item: item.get("email") == email)
	if not matches or not verify_password(password, matches[0]["hash_password"]):
		raise ValueError("Invalid email or password")

	return manager_type(_public_user(matches[0]), token_urlsafe(32))


def _change_password(
	user: Optional[UserData],
	session_token: Optional[str],
	store_type,
	current_password: str,
	new_password: str,
) -> None:
	if user is None or session_token is None:
		raise ValueError("User is not logged in")

	store = store_type()
	matches = store.search(lambda item: item.get("id") == user["id"])
	if not matches or not verify_password(
		current_password, matches[0]["hash_password"]
	):
		raise ValueError("Current password is incorrect")

	updated_user = matches[0]
	updated_user["hash_password"] = hash_password(new_password)
	store.delete(matches[0])
	store.add(updated_user)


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
		return _register(cls, ClientStore, name, email, password)

	@classmethod
	def login(cls, email: str, password: str) -> "ClientManager":
		return _login(cls, ClientStore, email, password)

	def logout(self) -> None:
		self.session_token = None
		self.user = None

	def change_password(self, current_password: str, new_password: str) -> None:
		_change_password(
			self.user,
			self.session_token,
			ClientStore,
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
		return _register(cls, DeveloperStore, name, email, password)

	@classmethod
	def login(cls, email: str, password: str) -> "DeveloperManager":
		return _login(cls, DeveloperStore, email, password)

	def logout(self) -> None:
		self.session_token = None
		self.user = None

	def change_password(self, current_password: str, new_password: str) -> None:
		_change_password(
			self.user,
			self.session_token,
			DeveloperStore,
			current_password,
			new_password,
		)

	def is_logged_in(self) -> bool:
		return self.session_token is not None
