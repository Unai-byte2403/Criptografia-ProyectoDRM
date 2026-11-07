
from config.data_config import DEVELOPER_STORE_FILE_PATH
from stores.base_store import BaseStore

class DeveloperStore(BaseStore):
    """Store for developer data persisted as JSON."""
    def __init__(self):
        super().__init__(DEVELOPER_STORE_FILE_PATH)

    def _validate_item(self, item: dict) -> None:
        """Validate that the item has the required fields."""

        # TODO: ver como guardar la private key
        required_fields = ["id", "name", "email", "hash_password"]
        for field in required_fields:
            if field not in item:
                raise ValueError(f"Missing required field: {field}")