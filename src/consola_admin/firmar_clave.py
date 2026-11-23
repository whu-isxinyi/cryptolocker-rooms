"""El admin revisa los usuarios pendientes y firma sus claves públicas (RSA-PSS).
Ejecutar desde la raíz:  python -m src.consola_admin.firmar_clave"""
import hashlib
from getpass import getpass

from cryptography.exceptions import InvalidTag
from src.servicios.auditoria import registrar_evento
from src.config import RUTA_PRIV_ADMIN, AAD_ADMIN
from src.base.criptografia import (cargar_priv, abrir_con_contrasena, firmar,
                                   datos_a_firmar)
from src.base.base_datos import listar_pendientes, guardar_firma


def cargar_priv_admin():
    """Pide la contraseña y descifra la privada del admin. None si falla."""
    contrasena = getpass("Contraseña del admin: ")
    try:
        with open(RUTA_PRIV_ADMIN, "rb") as f:
            return cargar_priv(abrir_con_contrasena(f.read(), contrasena, AAD_ADMIN))
    except (InvalidTag, FileNotFoundError):
        # InvalidTag: contraseña mala o fichero manipulado. Nunca se continúa.
        print("Contraseña incorrecta, fichero manipulado o claves sin crear")
        return None


def firmar_pendientes():
    """Recorre los usuarios sin firma y firma los que el admin apruebe."""
    pendientes = listar_pendientes()
    if not pendientes:
        print("No hay solicitudes pendientes")
        return

    priv_admin = cargar_priv_admin()
    if priv_admin is None:
        return

    for usuario, pub_bytes in pendientes:
        # Huella SHA-256 de la clave pública: el admin puede comprobarla con el
        # usuario por otro canal (teléfono...) antes de firmar.
        huella = hashlib.sha256(pub_bytes).hexdigest()[:16]
        print(f"\nUsuario: {usuario}   Huella de clave pública: {huella}")
        if input("¿Firmar? (s/n): ").strip().lower() != "s":
            continue
        # Se firma usuario|clave_pública con RSA-PSS (SHA-256)
        guardar_firma(usuario, firmar(priv_admin, datos_a_firmar(usuario, pub_bytes)))
        print("Firmada (RSA-PSS, SHA-256)")
        registrar_evento(f"FIRMA_CLAVE usuario={usuario}")


if __name__ == "__main__":
    firmar_pendientes()