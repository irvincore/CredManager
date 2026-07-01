from __future__ import annotations

import base64
import csv
import datetime as dt
import json
from pathlib import Path

from .config import CREDENTIAL_TYPES
from .repository import CredentialRepository
from .security import MasterKey


def now_text() -> str:
    return dt.datetime.now().isoformat(sep=" ", timespec="seconds")


def validate_credential(tipo: str, nombre: str, host: str, usuario: str, password: str) -> None:
    if tipo not in CREDENTIAL_TYPES:
        raise ValueError("Tipo invalido")
    required = {
        "Nombre/Alias": nombre,
        "Host": host,
        "Usuario": usuario,
        "Contraseña": password,
    }
    for label, value in required.items():
        if not value.strip():
            raise ValueError(f"{label} es obligatorio")


def import_csv(path: Path, repo: CredentialRepository, master_key: MasterKey) -> int:
    records = []
    with Path(path).open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        required = {"tipo", "nombre", "host", "usuario", "password", "notas"}
        fieldnames = {field.strip() for field in reader.fieldnames or []}
        missing = required - fieldnames
        if missing:
            raise ValueError(f"Faltan columnas: {', '.join(sorted(missing))}")

        for row in reader:
            tipo = (row.get("tipo") or "").strip()
            nombre = (row.get("nombre") or "").strip()
            host = (row.get("host") or "").strip()
            usuario = (row.get("usuario") or "").strip()
            password = (row.get("password") or "").strip()
            notas = (row.get("notas") or "").strip()
            validate_credential(tipo, nombre, host, usuario, password)
            records.append(
                (tipo, nombre, host, usuario, master_key.encrypt_text(password), notas, now_text())
            )
    return repo.insert_many(records)


def export_plain_csv(path: Path, repo: CredentialRepository, master_key: MasterKey) -> int:
    rows = repo.list_credentials()
    with Path(path).open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["id", "tipo", "nombre", "host", "usuario", "password", "notas", "updated_at"])
        for row in rows:
            try:
                password = master_key.decrypt_text(row.password_enc)
            except Exception:
                password = "<error>"
            writer.writerow(
                [row.id, row.tipo, row.nombre, row.host, row.usuario, password, row.notas, row.updated_at]
            )
    return len(rows)


def export_encrypted_cmdb(path: Path, repo: CredentialRepository, master_key: MasterKey) -> int:
    rows = repo.list_credentials()
    payload = [
        {
            "id": row.id,
            "tipo": row.tipo,
            "nombre": row.nombre,
            "host": row.host,
            "usuario": row.usuario,
            "password_enc": base64.b64encode(row.password_enc).decode("ascii"),
            "notas": row.notas,
            "updated_at": row.updated_at,
        }
        for row in rows
    ]
    blob = json.dumps(
        {
            "exported_at": now_text(),
            "records": payload,
        }
    ).encode("utf-8")
    Path(path).write_bytes(master_key.fernet.encrypt(blob))
    return len(rows)

