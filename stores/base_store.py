

import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Callable, Dict, List, Union


class BaseStore:
	"""Base class for stores persisted as JSON."""

	def __init__(self, file_path: Union[str, Path]) -> None:
		self.file_path = Path(file_path)
		self.data: List[Dict[str, Any]] = self._load()

	def _load(self) -> List[Dict[str, Any]]:
		if not self.file_path.exists():
			return []

		with self.file_path.open("r", encoding="utf-8") as file:
			data = json.load(file)

		if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
			raise ValueError("The store JSON must contain a list of objects")
		return data

	def save(self) -> None:
		"""Write the current data to the JSON file."""
		self.file_path.parent.mkdir(parents=True, exist_ok=True)
		with self.file_path.open("w", encoding="utf-8") as file:
			json.dump(self.data, file, indent=2, ensure_ascii=False)

	def add(self, item: Dict[str, Any]) -> None:
		"""Append one object without replacing existing objects."""
		self._validate_item(item)
		self.data.append(deepcopy(item))
		self.save()

	def add_many(self, items: List[Dict[str, Any]]) -> None:
		"""Append multiple objects without replacing existing objects."""
		if not all(isinstance(item, dict) for item in items):
			raise TypeError("Every item must be a dictionary")
		for item in items:
			self._validate_item(item)
		self.data.extend(deepcopy(items))
		self.save()

	def delete(self, item: Dict[str, Any]) -> bool:
		"""Delete the first object exactly equal to ``item``.

		Returns whether an object was deleted.
		"""
		self._validate_item(item)
		try:
			self.data.remove(item)
		except ValueError:
			return False
		self.save()
		return True

	def delete_where(self, predicate: Callable[[Dict[str, Any]], bool]) -> int:
		"""Delete every object for which ``predicate`` returns true."""
		remaining = [stored_item for stored_item in self.data if not predicate(stored_item)]
		deleted_count = len(self.data) - len(remaining)
		if deleted_count:
			self.data = remaining
			self.save()
		return deleted_count

	def search(self, predicate: Callable[[Dict[str, Any]], bool]) -> List[Dict[str, Any]]:
		"""Return copies of every object for which ``predicate`` returns true."""
		return [
			deepcopy(stored_item)
			for stored_item in self.data
			if predicate(stored_item)
		]

	def clear(self) -> None:
		"""Delete all stored objects."""
		if self.data:
			self.data.clear()
			self.save()

	def all(self) -> List[Dict[str, Any]]:
		"""Return a copy of all stored objects."""
		return deepcopy(self.data)

	@staticmethod
	def _validate_item(item: Dict[str, Any]) -> None:
		if not isinstance(item, dict):
			raise TypeError("The item must be a dictionary")
    