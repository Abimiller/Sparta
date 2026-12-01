"""Core logic for the encrypted journal: crypto, storage and search.

This module never imports Tkinter, so everything here can be tested
without opening a window.

On-disk layout (inside the data directory):
    journal.meta        JSON: format version, KDF settings, salt, password verifier
    DD-MM-YYYY.txt      one file per day; Fernet tokens separated by ENTRY_BREAK
                        (same entry format as the original app)
    journal.salt        (legacy only) original salt file, renamed *.legacy after upgrade
    backup_legacy/      copy of the original entry files, made before an upgrade
"""
from __future__ import annotations

import base64
import json
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Callable, List, Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------------------------------------------------------------- constants
FORMAT_VERSION = 2
DEFAULT_ITERATIONS = 600_000      # PBKDF2-HMAC-SHA256 (original app used 2000)
LEGACY_ITERATIONS = 2_000
SALT_BYTES = 16
ENTRY_BREAK = b"\n Entry_Break \n"  # kept identical to the original app
VERIFIER_PLAINTEXT = b"journal-password-ok"
META_NAME = "journal.meta"
LEGACY_SALT_NAME = "journal.salt"
ENV_DATA_DIR = "JOURNAL_DATA_DIR"
_DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
_MONTHS = ("January", "February", "March", "April", "May", "June", "July",
           "August", "September", "October", "November", "December")
_ENTRY_FILE_RE = re.compile(r"^(\d{2})-(\d{2})-(\d{4})\.txt$")


# ---------------------------------------------------------------- exceptions
class JournalError(Exception):
    """Base class for all journal errors."""


class AuthenticationError(JournalError):
    """Wrong password."""


class NotInitializedError(JournalError):
    """The journal has not been created yet."""


class LockedError(JournalError):
    """The journal is locked (no key in memory)."""


class EmptyEntryError(JournalError):
    """Tried to save an empty entry."""


class CorruptDataError(JournalError):
    """Metadata or entry data is damaged."""


# ---------------------------------------------------------------- paths
def default_data_dir() -> Path:
    """Sandbox directory next to this file (or $JOURNAL_DATA_DIR if set).

    Never falls back to the user's home directory.
    """
    override = os.environ.get(ENV_DATA_DIR)
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parent / "journal_data"


# ---------------------------------------------------------------- crypto
def generate_salt() -> bytes:
    return os.urandom(SALT_BYTES)


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Derive a urlsafe-base64 Fernet key from a password with PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str) or password == "":
        raise ValueError("password must be a non-empty string")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 8:
        raise ValueError("salt must be at least 8 bytes")
    if iterations < 1:
        raise ValueError("iterations must be positive")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes(salt),
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def encrypt_text(cipher: Fernet, text: str) -> bytes:
    return cipher.encrypt(text.encode("utf-8"))


def decrypt_text(cipher: Fernet, token: bytes) -> str:
    """Decrypt a token. Raises CorruptDataError if it is invalid or tampered with."""
    try:
        return cipher.decrypt(token).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError, ValueError) as exc:
        raise CorruptDataError("entry could not be decrypted") from exc


# ---------------------------------------------------------------- file helpers
def atomic_write(path: Path, data: bytes) -> None:
    """Write a file so a crash never leaves a half-written file behind."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def split_blocks(raw: bytes) -> List[bytes]:
    return [b.strip() for b in raw.split(ENTRY_BREAK) if b.strip()]


def _file_date(name: str) -> Optional[date]:
    m = _ENTRY_FILE_RE.match(name)
    if not m:
        return None
    day, month, year = (int(g) for g in m.groups())
    try:
        return date(year, month, day)
    except ValueError:
        return None


# ---------------------------------------------------------------- data classes
@dataclass(frozen=True)
class Entry:
    day: date
    text: str

    @property
    def date_label(self) -> str:
        """British long form, e.g. 'Tuesday 1 December 2026' (always English, any PC locale)."""
        d = self.day
        return f"{_DAYS[d.weekday()]} {d.day} {_MONTHS[d.month - 1]} {d.year}"


@dataclass(frozen=True)
class Problem:
    filename: str
    index: int
    message: str


# ---------------------------------------------------------------- Journal
class Journal:
    """An encrypted journal stored in a sandbox directory."""

    def __init__(self, data_dir: Optional[os.PathLike] = None, iterations: int = DEFAULT_ITERATIONS):
        self.data_dir = Path(data_dir) if data_dir is not None else default_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._iterations_for_new = iterations
        self._cipher: Optional[Fernet] = None
        self.problems: List[Problem] = []

    # -- paths
    @property
    def meta_path(self) -> Path:
        return self.data_dir / META_NAME

    @property
    def legacy_salt_path(self) -> Path:
        return self.data_dir / LEGACY_SALT_NAME

    def entry_files(self) -> List[Path]:
        """Entry files in true chronological order (the old app sorted by text)."""
        files = [p for p in self.data_dir.iterdir() if p.is_file() and _file_date(p.name)]
        return sorted(files, key=lambda p: _file_date(p.name))

    # -- state
    @property
    def is_initialized(self) -> bool:
        return self.meta_path.exists() or self.legacy_salt_path.exists()

    @property
    def is_legacy(self) -> bool:
        return self.legacy_salt_path.exists() and not self.meta_path.exists()

    @property
    def is_unlocked(self) -> bool:
        return self._cipher is not None

    def lock(self) -> None:
        self._cipher = None

    def _require_unlocked(self) -> Fernet:
        if self._cipher is None:
            raise LockedError("journal is locked")
        return self._cipher

    # -- meta
    def _read_meta(self) -> dict:
        try:
            meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
            salt = base64.b64decode(meta["salt"], validate=True)
            iterations = int(meta["iterations"])
            verifier = meta["verifier"].encode("ascii")
            if int(meta["version"]) != FORMAT_VERSION or iterations < 1 or len(salt) < 8:
                raise ValueError("bad meta values")
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise CorruptDataError("journal.meta is missing or damaged") from exc
        return {"salt": salt, "iterations": iterations, "verifier": verifier}

    def _build_meta(self, password: str) -> tuple[bytes, Fernet]:
        salt = generate_salt()
        key = derive_key(password, salt, self._iterations_for_new)
        cipher = Fernet(key)
        meta = {
            "version": FORMAT_VERSION,
            "kdf": "PBKDF2HMAC-SHA256",
            "iterations": self._iterations_for_new,
            "salt": base64.b64encode(salt).decode("ascii"),
            "verifier": encrypt_text(cipher, VERIFIER_PLAINTEXT.decode()).decode("ascii"),
        }
        return json.dumps(meta, indent=2).encode("utf-8"), cipher

    # -- create / unlock
    def create(self, password: str) -> None:
        """Set up a brand-new journal with the given password."""
        if self.is_initialized:
            raise JournalError("a journal already exists in this folder")
        meta_bytes, cipher = self._build_meta(password)
        atomic_write(self.meta_path, meta_bytes)
        self._cipher = cipher

    def unlock(self, password: str) -> None:
        """Verify the password and unlock. Raises AuthenticationError if wrong.

        Verification happens here, immediately, so the GUI never opens on a bad password.
        """
        self._cipher = None
        if not self.is_initialized:
            raise NotInitializedError("no journal yet - call create() first")
        if not isinstance(password, str) or password == "":
            raise AuthenticationError("incorrect password")
        if self.is_legacy:
            self._unlock_legacy_and_upgrade(password)
            return
        meta = self._read_meta()
        cipher = Fernet(derive_key(password, meta["salt"], meta["iterations"]))
        try:
            ok = cipher.decrypt(meta["verifier"]) == VERIFIER_PLAINTEXT
        except InvalidToken:
            ok = False
        if not ok:
            raise AuthenticationError("incorrect password")
        self._cipher = cipher

    # -- legacy upgrade (original app: 2000 iterations, no verifier)
    def _unlock_legacy_and_upgrade(self, password: str) -> None:
        salt = self.legacy_salt_path.read_bytes()
        old_cipher = Fernet(derive_key(password, salt, LEGACY_ITERATIONS))
        files = self.entry_files()
        # Use the first entry as the password check (the old format had no verifier).
        for path in files:
            blocks = split_blocks(path.read_bytes())
            if blocks:
                try:
                    old_cipher.decrypt(blocks[0])
                except InvalidToken:
                    raise AuthenticationError("incorrect password") from None
                break
        self._upgrade_legacy(password, old_cipher, files)

    def _upgrade_legacy(self, password: str, old_cipher: Fernet, files: List[Path]) -> None:
        # 1. Decrypt everything first. If anything fails, nothing on disk has changed.
        plain: dict[Path, List[str]] = {}
        for path in files:
            texts = []
            for i, block in enumerate(split_blocks(path.read_bytes())):
                try:
                    texts.append(old_cipher.decrypt(block).decode("utf-8"))
                except (InvalidToken, UnicodeDecodeError) as exc:
                    raise CorruptDataError(f"{path.name} entry {i + 1} is damaged; upgrade aborted") from exc
            plain[path] = texts
        # 2. Back up originals.
        backup = self.data_dir / "backup_legacy"
        backup.mkdir(exist_ok=True)
        for path in files:
            target = backup / path.name
            if not target.exists():
                target.write_bytes(path.read_bytes())
        # 3. Re-encrypt with the new key, then swap files in.
        meta_bytes, new_cipher = self._build_meta(password)
        for path, texts in plain.items():
            data = b"".join(encrypt_text(new_cipher, t) + ENTRY_BREAK for t in texts)
            atomic_write(path, data)
        atomic_write(self.meta_path, meta_bytes)
        os.replace(self.legacy_salt_path, self.legacy_salt_path.with_name(LEGACY_SALT_NAME + ".legacy"))
        self._cipher = new_cipher

    # -- entries
    def add_entry(self, text: str, when: Optional[datetime] = None) -> Path:
        cipher = self._require_unlocked()
        text = (text or "").strip()
        if not text:
            raise EmptyEntryError("cannot save an empty entry")
        when = when or datetime.now()
        stamp = when.strftime("%H:%M:%S")  # original app wrote %M:%S:%H (a bug)
        full_text = f"\n  Logged at {stamp} \n" + text + "\n"
        path = self.data_dir / f"{when.strftime('%d-%m-%Y')}.txt"
        token = encrypt_text(cipher, full_text)
        with open(path, "ab") as fh:
            fh.write(token + ENTRY_BREAK)
            fh.flush()
            os.fsync(fh.fileno())
        return path

    def read_entries(self, newest_first: bool = True) -> List[Entry]:
        """All entries, newest first by default (pass newest_first=False for oldest first).

        Damaged blocks are skipped and listed in .problems.
        """
        cipher = self._require_unlocked()
        self.problems = []
        entries: List[Entry] = []
        for path in self.entry_files():
            day = _file_date(path.name)
            try:
                raw = path.read_bytes()
            except OSError as exc:
                self.problems.append(Problem(path.name, 0, f"cannot read file: {exc}"))
                continue
            for i, block in enumerate(split_blocks(raw), start=1):
                try:
                    entries.append(Entry(day, decrypt_text(cipher, block)))
                except CorruptDataError:
                    self.problems.append(Problem(path.name, i, "entry is damaged or was tampered with"))
        if newest_first:
            entries.reverse()  # days and entries within a day were gathered oldest-first
        return entries

    def search(self, keyword: str) -> List[Entry]:
        """Case-insensitive substring search over decrypted entries, newest first."""
        keyword = (keyword or "").strip()
        if not keyword:
            return []
        needle = keyword.casefold()
        return [e for e in self.read_entries() if needle in e.text.casefold()]
