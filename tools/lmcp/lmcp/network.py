"""A network kept on this computer: ~/.lmcp/<network>/network.json and root.key.

network.json has no secrets. root.key is the root private key, encrypted with
the network password. It never leaves this computer.
"""

import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .record import normalize_name

FORMAT = 1
DEFAULT_LEASE_MS = 300000  # the board's own default, written down so every board agrees


class NetworkError(Exception):
    pass


def home():
    """Where networks are kept. LMCP_HOME overrides ~/.lmcp."""
    return Path(os.environ.get("LMCP_HOME") or Path.home() / ".lmcp")


def network_names():
    root = home()
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if (p / "network.json").is_file())


def _write_private(path, data):
    temporary = path.with_name(path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, path)


class Network:
    def __init__(self, directory, data):
        self.directory = Path(directory)
        self.data = data

    # --- creating and loading ------------------------------------------------

    @classmethod
    def create(cls, name, password):
        """Create the network with a new root key and a random Network ID."""
        directory = home() / name
        if (directory / "network.json").exists():
            raise NetworkError(f"a network named {name} already exists")
        root_key = Ed25519PrivateKey.generate()
        public = root_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        data = {
            "format": FORMAT,
            "name": name,
            "network_id": 1 + secrets.randbelow(0xFFFE),  # 0x0001..0xfffe
            "root_public_key": public.hex(),
            "default_lease_ms": DEFAULT_LEASE_MS,
            "nodes": [],
        }
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        encrypted = root_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode()),
        )
        _write_private(directory / "root.key", encrypted)
        network = cls(directory, data)
        network.save()
        return network, root_key

    @classmethod
    def load(cls, name):
        directory = home() / name
        try:
            data = json.loads((directory / "network.json").read_text())
        except FileNotFoundError:
            raise NetworkError(f"no network named {name}") from None
        except ValueError as error:
            raise NetworkError(f"{directory / 'network.json'} is damaged: {error}") from None
        if data.get("format") != FORMAT:
            raise NetworkError(f"{directory / 'network.json'} was written by a newer lmcp")
        return cls(directory, data)

    def save(self):
        text = json.dumps(self.data, indent=2) + "\n"
        _write_private(self.directory / "network.json", text.encode())

    def unlock(self, password):
        """Return the root private key, or raise NetworkError for a wrong password."""
        try:
            key = serialization.load_pem_private_key((self.directory / "root.key").read_bytes(), password.encode())
        except FileNotFoundError:
            raise NetworkError(f"{self.directory / 'root.key'} is missing; restore it from your backup") from None
        except (ValueError, TypeError):
            raise NetworkError("wrong password") from None
        if not isinstance(key, Ed25519PrivateKey) or key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw) != self.root_public_key:
            raise NetworkError("root.key does not belong to this network")
        return key

    # --- fields ----------------------------------------------------------------

    @property
    def name(self):
        return self.data["name"]

    @property
    def network_id(self):
        return self.data["network_id"]

    @property
    def root_public_key(self):
        return bytes.fromhex(self.data["root_public_key"])

    @property
    def default_lease_ms(self):
        return self.data["default_lease_ms"]

    @property
    def nodes(self):
        return self.data["nodes"]

    # --- nodes -----------------------------------------------------------------

    def find_name(self, name):
        name = name.lower()
        return next((n for n in self.nodes if n["name"] == name), None)

    def find_key(self, public_key):
        return next((n for n in self.nodes if n["public_key"] == public_key.hex()), None)

    def find_id(self, node_id):
        return next((n for n in self.nodes if n["id"] == node_id), None)

    def next_node_id(self):
        used = {n["id"] for n in self.nodes}
        return next(i for i in range(1, 0xFFFF) if i not in used)

    def check_new_name(self, name):
        """Return the stored form of a new node name, or raise NetworkError."""
        stored = normalize_name(name)
        if stored is None:
            raise NetworkError("use 1 to 16 letters, digits, - or _")
        if self.find_name(stored) is not None:
            raise NetworkError(f"there is already a node named {stored}")
        return stored

    def add_node(self, name, node_id, roles, version, public_key, record):
        self.nodes.append({"name": name, "id": node_id, "roles": roles, "version": version,
                           "public_key": public_key.hex(), "record": record.hex(), "delivered": True})
        self.save()

    def update_node(self, node, roles, version, record, delivered, public_key=None):
        """Keeps a newly signed record. delivered is False until a board has it."""
        node.update(roles=roles, version=version, record=record.hex(), delivered=delivered)
        if public_key is not None:
            node["public_key"] = public_key.hex()
        self.save()
