"""
Revisión y firma de claves públicas pendientes (RSA-PSS) por parte del administrador.

Ejecución desde la raíz:
    python -m src.consola_admin.firmar_clave
"""
import hashlib
from getpass import getpass

from cryptography.exceptions import InvalidTag

from src.config import RUTA_PRIV_ADMIN, AAD_ADMIN
from src.base.criptografia import (cargar_priv, abrir_con_contrasena, firmar,
                                   datos_a_firmar)
from src.base.base_datos import listar_pendientes, guardar_firma
from src.servicios.auditoria import registrar_evento


def cargar_priv_admin():
    """Pide la contraseña y descifra la clave privada del admin. Devuelve None si falla."""
    contrasena = getpass("Contraseña del admin: ")
    try:
        with open(RUTA_PRIV_ADMIN, "rb") as f:
            return cargar_priv(abrir_con_contrasena(f.read(), contrasena, AAD_ADMIN))
    except (InvalidTag, FileNotFoundError):
        print("Contraseña incorrecta, fichero manipulado o claves sin crear")
        return None


def firmar_pendientes():
    """Recorre los usuarios pendientes de aprobación y firma los que el admin confirme."""
    pendientes = listar_pendientes()
    if not pendientes:
        print("No hay solicitudes pendientes")
        return

    priv_admin = cargar_priv_admin()
    if priv_admin is None:
        return

    for usuario, pub_bytes in pendientes:
        # Huella SHA-256 resumida para verificar la clave fuera de banda
        huella = hashlib.sha256(pub_bytes).hexdigest()[:16]
        print(f"\nUsuario: {usuario}   Huella de clave pública: {huella}")
        if input("¿Firmar? (s/n): ").strip().lower() != "s":
            continue

        guardar_firma(usuario, firmar(priv_admin, datos_a_firmar(usuario, pub_bytes)))
        print("Firmada (RSA-PSS, SHA-256)")
        registrar_evento(f"FIRMA_CLAVE usuario={usuario}")


if __name__ == "__main__":
    firmar_pendientes()