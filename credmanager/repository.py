from __future__ import annotations

import base64
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .config import CREDENTIAL_TYPES, DB_FILE
from .security import MasterKey, derive_key, new_salt


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tipo TEXT NOT NULL CHECK (tipo IN ('Servidor','Base de Datos','Pagina Web')),
    nombre TEXT NOT NULL,
    host TEXT NOT NULL,
    usuario TEXT NOT NULL,
    password_enc BLOB NOT NULL,
    notas TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_credentials_nombre ON credentials(nombre);
CREATE INDEX IF NOT EXISTS idx_credentials_host ON credentials(host);
CREATE INDEX IF NOT EXISTS idx_credentials_tipo ON credentials(tipo);
"""


@dataclass(frozen=True)
class Credential:
    id: int | None
    tipo: str
    nombre: str
    host: str
    usuario: str
    password_enc: bytes
    notas: str
    updated_at: str


class CredentialRepository:
    def __init__(self, db_file: Path = DB_FILE):
        self.db_file = Path(db_file)
        self.conn = sqlite3.connect(self.db_file)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def get_setting(self, key: str) -> str | None:
        cur = self.conn.cursor()
        cur.execute("SELECT v FROM settings WHERE k=?", (key,))
        row = cur.fetchone()
        return row[0] if row else None

    def set_setting(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO settings(k,v) VALUES(?,?) "
            "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (key, value),
        )
        self.conn.commit()

    def has_master_password(self) -> bool:
        return self.get_setting("kdf_salt") is not None

    def create_master_key(self, password: str) -> MasterKey:
        salt = new_salt(16)
        fernet = Fernet(derive_key(password, salt))
        self.set_setting("kdf_salt", base64.b64encode(salt).decode("ascii"))
        self.set_setting("verifier", base64.b64encode(fernet.encrypt(b"OK")).decode("ascii"))
        return MasterKey(fernet)

    def unlock_master_key(self, password: str) -> MasterKey:
        salt_b64 = self.get_setting("kdf_salt")
        verifier_b64 = self.get_setting("verifier")
        if not salt_b64 or not verifier_b64:
            raise ValueError("No existe una contraseña maestra configurada")

        salt = base64.b64decode(salt_b64)
        fernet = Fernet(derive_key(password, salt))
        try:
            test = fernet.decrypt(base64.b64decode(verifier_b64))
        except InvalidToken as exc:
            raise ValueError("Contraseña maestra incorrecta") from exc
        if test != b"OK":
            raise ValueError("Contraseña maestra incorrecta")
        return MasterKey(fernet)

    def list_credentials(self, term: str = "") -> list[Credential]:
        term = term.strip()
        cur = self.conn.cursor()
        if term:
            like = f"%{term}%"
            cur.execute(
                """
                SELECT id,tipo,nombre,host,usuario,password_enc,notas,updated_at
                FROM credentials
                WHERE nombre LIKE ? OR host LIKE ? OR usuario LIKE ? OR tipo LIKE ?
                ORDER BY nombre ASC
                """,
                (like, like, like, like),
            )
        else:
            cur.execute(
                """
                SELECT id,tipo,nombre,host,usuario,password_enc,notas,updated_at
                FROM credentials
                ORDER BY nombre ASC
                """
            )
        return [self._row_to_credential(row) for row in cur.fetchall()]

    def get_credential(self, credential_id: int) -> Credential | None:
        cur = self.conn.cursor()
        cur.execute(
            """
            SELECT id,tipo,nombre,host,usuario,password_enc,notas,updated_at
            FROM credentials
            WHERE id=?
            """,
            (credential_id,),
        )
        row = cur.fetchone()
        return self._row_to_credential(row) if row else None

    def save_credential(
        self,
        credential_id: int | None,
        tipo: str,
        nombre: str,
        host: str,
        usuario: str,
        password_enc: bytes,
        notas: str,
        updated_at: str,
    ) -> None:
        if tipo not in CREDENTIAL_TYPES:
            raise ValueError("Tipo invalido")
        if credential_id is None:
            self.conn.execute(
                """
                INSERT INTO credentials (tipo,nombre,host,usuario,password_enc,notas,updated_at)
                VALUES (?,?,?,?,?,?,?)
                """,
                (tipo, nombre, host, usuario, password_enc, notas, updated_at),
            )
        else:
            self.conn.execute(
                """
                UPDATE credentials
                   SET tipo=?, nombre=?, host=?, usuario=?, password_enc=?, notas=?, updated_at=?
                 WHERE id=?
                """,
                (tipo, nombre, host, usuario, password_enc, notas, updated_at, credential_id),
            )
        self.conn.commit()

    def delete_credential(self, credential_id: int) -> None:
        self.conn.execute("DELETE FROM credentials WHERE id=?", (credential_id,))
        self.conn.commit()

    def insert_many(self, records: list[tuple[str, str, str, str, bytes, str, str]]) -> int:
        self.conn.executemany(
            """
            INSERT INTO credentials (tipo,nombre,host,usuario,password_enc,notas,updated_at)
            VALUES (?,?,?,?,?,?,?)
            """,
            records,
        )
        self.conn.commit()
        return len(records)

    @staticmethod
    def _row_to_credential(row) -> Credential:
        return Credential(
            id=row[0],
            tipo=row[1],
            nombre=row[2],
            host=row[3],
            usuario=row[4],
            password_enc=row[5],
            notas=row[6] or "",
            updated_at=row[7],
        )

