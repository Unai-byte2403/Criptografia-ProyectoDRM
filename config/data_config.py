
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data" / "stores"

CLIENT_STORE_FILE_PATH = DATA_DIR / "clients.json"
DEVELOPER_STORE_FILE_PATH = DATA_DIR / "developers.json"
BINARY_PROGRAM_STORE_FILE_PATH = DATA_DIR / "binary_programs.json"
