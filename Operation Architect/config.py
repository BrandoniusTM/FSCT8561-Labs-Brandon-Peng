"""Local-only paths and settings for Operation Architect (FSCT 8561)."""
from pathlib import Path
import os

BASE = Path(os.environ.get('ARCHITECT_HOME', Path(__file__).resolve().parent))
HOST = '127.0.0.1'
PORT = int(os.environ.get('ARCHITECT_PORT', '8766'))
USERNAME = 'analyst'
CERT = BASE / 'server.crt'
PRIVATE_KEY = BASE / 'server.key'
ACCOUNT = BASE / 'account.json'
FERNET_KEY = BASE / 'shared_evidence.key'
RECEIVED = BASE / 'received'
LOGFILE = BASE / 'security_events.log'
DISCOVERY_LOG = BASE / 'discovery.jsonl'
MAX_FRAME = 2_000_000
MAX_PLAINTEXT = 100_000
SIGNATURE = b'The Architect'
