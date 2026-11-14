"""
This module provides a store for program data persisted as JSON. It extends the BaseStore
class and implements validation for required fields
"""

from typing import Any, Dict

from config.data_config import BINARY_PROGRAM_STORE_FILE_PATH
from stores.base_store import BaseStore


class BinaryProgramStore(BaseStore):
    """ Store for program data persisted as JSON """

    def __init__(self) -> None:
        super().__init__(BINARY_PROGRAM_STORE_FILE_PATH)

    @staticmethod
    def _validate_item(item: Dict[str, Any]) -> None:
        """ Validate that the item is a dictionary with all required program fields """
        BaseStore._validate_item(item)
        required_fields = [
            "id",
            "name",
            "developer_id",
            "encrypted_package_path",
            "encrypted_aes_key",
        ]
        for field in required_fields:
            if field not in item:
                raise ValueError(f"Missing required field: {field}")
