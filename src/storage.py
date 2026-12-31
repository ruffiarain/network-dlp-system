"""SQLite data layer: admin users, hash-chained events, encrypted evidence."""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("DLP_DATA_DIR", ROOT / "data"))
GENESIS = "0" * 64
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}
HASHED_FIELDS = ("id", "ts", "src_ip", "dst_ip", "dst_host", "dst_port", "protocol",
                 "data_type", "risk", "action", "masked_value", "detail",
                 "evidence_sha256", "prev_hash")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
    dst_host TEXT NOT NULL, dst_port INTEGER NOT NULL, protocol TEXT NOT NULL,
    data_type TEXT NOT NULL, risk TEXT NOT NULL, action TEXT NOT NULL,
    masked_value TEXT NOT NULL, detail TEXT NOT NULL, evidence BLOB NOT NULL,
    evidence_sha256 TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS chain_head (
    id INTEGER PRIMARY KEY CHECK (id = 1), count INTEGER NOT NULL,
    entry_hash TEXT NOT NULL, mac TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS access_log (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, username TEXT NOT NULL,
    event_id INTEGER NOT NULL, outcome TEXT NOT NULL);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **SCRYPT)
    return "scrypt${n}${r}${p}$".format(**SCRYPT) + f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt),
                                n=int(n), r=int(r), p=int(p), dklen=len(digest) // 2)
    except ValueError:
        return False
    return hmac.compare_digest(actual.hex(), digest)


def load_key(data_dir: Path) -> bytes:
    """256-bit master key from DLP_KEY (base64) or data_dir/secret.key (mode 0600)."""
    encoded = os.environ.get("DLP_KEY")
    if not encoded:
        path = data_dir / "secret.key"
        if not path.exists():
            data_dir.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(base64.urlsafe_b64encode(AESGCM.generate_key(256)))
            except FileExistsError:
                pass
        encoded = path.read_text().strip()
    key = base64.urlsafe_b64decode(encoded)
    if len(key) != 32:
        raise ValueError("master key must be 32 bytes, base64 encoded")
    return key


def compute_entry_hash(row: dict) -> str:
    canonical = json.dumps({f: row[f] for f in HASHED_FIELDS}, sort_keys=True,
                           separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


class Storage:
    def __init__(self, db_path: str | os.PathLike | None = None, key: bytes | None = None):
        self.db_path = Path(db_path or os.environ.get("DLP_DB") or DATA_DIR / "dlp.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._key = key or load_key(self.db_path.parent)
        self._mac_key = hmac.new(self._key, b"chain-head", hashlib.sha256).digest()
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    # ---- users
    def set_user(self, username: str, password: str) -> None:
        if len(password) < 8:
            raise ValueError("password must be at least 8 characters")
        with self._connect() as db:
            db.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?) "
                       "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash",
                       (username, hash_password(password), now()))

    def check_user(self, username: str, password: str) -> bool:
        with self._connect() as db:
            row = db.execute("SELECT password_hash FROM users WHERE username=?",
                             (username,)).fetchone()
        # Hash even for unknown users so response time does not reveal valid names.
        stored = row["password_hash"] if row else "scrypt$16384$8$1$" + "00" * 16 + "$" + "00" * 32
        return verify_password(password, stored) and row is not None

    # ---- evidence encryption
    def encrypt(self, plaintext: str, aad: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self._key).encrypt(nonce, plaintext.encode("utf-8", "replace"), aad)

    def decrypt(self, blob: bytes, aad: bytes) -> str:
        return AESGCM(self._key).decrypt(blob[:12], blob[12:], aad).decode("utf-8")

    @staticmethod
    def _aad(row) -> bytes:
        return "|".join(str(row[f]) for f in ("ts", "src_ip", "dst_ip", "data_type")).encode()

    def _head_mac(self, count: int, entry_hash: str) -> str:
        return hmac.new(self._mac_key, f"{count}:{entry_hash}".encode(), hashlib.sha256).hexdigest()

    # ---- events
    def add_event(self, *, src_ip: str, dst_ip: str, dst_port: int, protocol: str,
                  data_type: str, risk: str, action: str, masked_value: str,
                  evidence: str, dst_host: str = "", detail: str = "") -> int:
        row = {"ts": now(), "src_ip": src_ip, "dst_ip": dst_ip, "dst_host": dst_host,
               "dst_port": int(dst_port), "protocol": protocol, "data_type": data_type,
               "risk": risk, "action": action, "masked_value": masked_value,
               "detail": detail[:500]}
        blob = self.encrypt(evidence[:4096], self._aad(row))
        row["evidence_sha256"] = hashlib.sha256(blob).hexdigest()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")  # serialises writers: proxy and sniffer share the DB
            try:
                head = db.execute("SELECT count, entry_hash FROM chain_head WHERE id=1").fetchone()
                last = db.execute("SELECT id, entry_hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
                count = head["count"] if head else 0
                row["id"] = max(count, last["id"] if last else 0) + 1
                row["prev_hash"] = head["entry_hash"] if head else GENESIS
                row["entry_hash"] = compute_entry_hash(row)
                columns = list(row) + ["evidence"]
                db.execute(f"INSERT INTO events({','.join(columns)}) "
                           f"VALUES({','.join('?' * len(columns))})", [*row.values(), blob])
                db.execute("INSERT OR REPLACE INTO chain_head VALUES(1,?,?,?)",
                           (row["id"], row["entry_hash"], self._head_mac(row["id"], row["entry_hash"])))
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        return row["id"]

    def list_events(self, risk: str = "", action: str = "", data_type: str = "",
                    limit: int | None = 200) -> list[dict]:
        clauses, params = [], []
        for column, value in (("risk", risk), ("action", action), ("data_type", data_type)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        sql = "SELECT " + ",".join(HASHED_FIELDS + ("entry_hash",)) + " FROM events"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC"
        if limit:
            sql += " LIMIT ?"
            params.append(limit)
        with self._connect() as db:
            return [dict(row) for row in db.execute(sql, params)]

    def read_evidence(self, event_id: int, username: str) -> str:
        with self._connect() as db:
            row = db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            if row is None:
                raise KeyError(event_id)
            try:
                text = self.decrypt(row["evidence"], self._aad(row))
                outcome = "decrypted"
            except (InvalidTag, ValueError):
                text, outcome = None, "integrity failure"
            db.execute("INSERT INTO access_log(ts,username,event_id,outcome) VALUES(?,?,?,?)",
                       (now(), username, event_id, outcome))
        if text is None:
            raise ValueError("evidence failed authentication: it was altered or the key differs")
        return text

    def verify_chain(self) -> dict:
        previous, checked = GENESIS, 0

        def fail(event_id, reason):
            return {"ok": False, "checked": checked, "bad_id": event_id, "reason": reason}

        with self._connect() as db:
            db.execute("BEGIN")  # one consistent snapshot of rows and head
            head = db.execute("SELECT * FROM chain_head WHERE id=1").fetchone()
            for record in db.execute("SELECT * FROM events ORDER BY id"):
                row = dict(record)
                if row["id"] != checked + 1:
                    return fail(checked + 1, "row missing (deleted or renumbered)")
                if row["prev_hash"] != previous:
                    return fail(row["id"], "prev_hash does not match the previous entry")
                if compute_entry_hash(row) != row["entry_hash"]:
                    return fail(row["id"], "row contents do not match entry_hash")
                if hashlib.sha256(row["evidence"]).hexdigest() != row["evidence_sha256"]:
                    return fail(row["id"], "encrypted evidence was modified")
                previous, checked = row["entry_hash"], checked + 1
            db.execute("COMMIT")
        if head is None:
            return fail(1, "chain head is missing") if checked else \
                {"ok": True, "checked": 0, "bad_id": None, "reason": "empty log"}
        if not hmac.compare_digest(head["mac"], self._head_mac(head["count"], head["entry_hash"])):
            return fail(checked, "chain head signature is invalid")
        if head["count"] != checked or head["entry_hash"] != previous:
            return fail(checked + 1, "newest rows were removed or the chain was rewritten")
        return {"ok": True, "checked": checked, "bad_id": None, "reason": "all entries verified"}


def main() -> None:
    parser = argparse.ArgumentParser(description="DLP database administration")
    parser.add_argument("command", choices=["init", "verify"])
    parser.add_argument("--admin-user", default="admin")
    args = parser.parse_args()
    store = Storage()
    if args.command == "init":
        password = os.environ.get("DLP_ADMIN_PASSWORD")
        if not password:
            password = getpass.getpass(f"New password for '{args.admin_user}' (min 8 chars): ")
            if password != getpass.getpass("Repeat password: "):
                raise SystemExit("Passwords do not match.")
        try:
            store.set_user(args.admin_user, password)
        except ValueError as error:
            raise SystemExit(str(error))
        print(f"Database ready at {store.db_path}; admin '{args.admin_user}' saved.")
    else:
        result = store.verify_chain()
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["ok"] else 1)


if __name__ == "__main__":
    main()
