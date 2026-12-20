import base64
import getpass
import json
import os
from datetime import datetime
import pandas as pd
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

EXCEL_FILE = "Gestione_Credenziali_Reschio.xlsx"
SHEET_NAME = "Password"
OUT_JS = "credenziali-data.js"
ITERATIONS = 100_000


def clean_str(val):
    if pd.isna(val):
        return ""
    return str(val).strip()


def format_date(val):
    if pd.isna(val):
        return ""
    if isinstance(val, (datetime, pd.Timestamp)):
        return val.strftime("%d/%m/%Y")
    s = str(val).strip()
    if s.endswith("00:00:00"):
        try:
            return pd.to_datetime(s).strftime("%d/%m/%Y")
        except Exception:
            pass
    return s


def encrypt_payload(data_bytes: bytes, pin: str) -> dict:
    salt = os.urandom(16)
    iv = os.urandom(12)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key = kdf.derive(pin.encode("utf-8"))
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, data_bytes, None)
    return {
        "iterations": ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "updatedAt": datetime.now().strftime("%d/%m/%Y %H:%M"),
    }


def main():
    df = pd.read_excel(EXCEL_FILE, sheet_name=SHEET_NAME)
    df.columns = [str(c).strip() for c in df.columns]

    records = []
    for _, row in df.iterrows():
        servizio = clean_str(row.get("SERVIZIO"))
        if not servizio:
            continue
        records.append({
            "posizione": clean_str(row.get("POSIZIONE")).upper() or "ALTRO",
            "servizio": servizio,
            "account": clean_str(row.get("ACCOUNT")),
            "password": clean_str(row.get("PASSWORD")),
            "dominio": clean_str(row.get("DOMINIO")),
            "sito": clean_str(row.get("SITO")),
            "data": format_date(row.get("DATA")),
        })

    pin = getpass.getpass("Inserisci PIN Supervisore: ").strip()
    pin_confirm = getpass.getpass("Conferma PIN Supervisore: ").strip()
    if not pin or pin != pin_confirm:
        raise SystemExit("Errore: PIN vuoto o non corrispondente.")

    payload = encrypt_payload(
        json.dumps(records, ensure_ascii=False).encode("utf-8"),
        pin,
    )

    with open(OUT_JS, "w", encoding="utf-8") as f:
        f.write(f"window.RESCHIO_VAULT = {json.dumps(payload, indent=2)};\n")

    print(f"OK: {len(records)} credenziali cifrate in {OUT_JS}")


if __name__ == "__main__":
    main()
