
from config.data_config import PROGRAM_STORE_FILE_PATH
from stores.base_store import BaseStore


class BinaryProgramStore(BaseStore):
    """Store for program data persisted as JSON."""

    def __init__(self):
        super().__init__(PROGRAM_STORE_FILE_PATH)

    def _validate_item(self, item: dict) -> None:
        """Validate that the item has the required fields."""
        required_fields = ["id", "name", "developper_id", "encrypted_package_path", "encrypted_aes_key"]
        for field in required_fields:
            if field not in item:
                raise ValueError(f"Missing required field: {field}")
