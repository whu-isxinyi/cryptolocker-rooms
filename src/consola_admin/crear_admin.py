"""Fase 0: preparación del sistema. Se ejecuta UNA sola vez.

Crea:
  - el par de claves RSA-3072 del admin (su "sello" para firmar),
  - CLAVE_LOG (clave secreta del HMAC del historial),
  - las taquillas en la base de datos.
Ejecutar desde la raíz:  python -m src.consola_admin.crear_admin
"""
import os
from getpass import getpass

from src.config import (CARPETA_DATOS, RUTA_PRIV_ADMIN, RUTA_PUB_ADMIN,
                        RUTA_CLAVE_LOG, AAD_ADMIN)
from src.base.criptografia import (generacion_claves, priv_a_bytes, pub_a_bytes,
                                   proteger_con_contrasena)
from src.base.base_datos import crear_taquilla
from src.servicios.usuarios import contrasena_robusta

# Máximo de taquillas que se pueden crear de una vez (validación de entrada)
MAX_TAQUILLAS = 500


def crear_claves_admin(contrasena: str) -> None:
    """Genera el par RSA del admin. La privada se guarda CIFRADA (AES-GCM, clave
    derivada de su contraseña con PBKDF2). La pública va en claro, fuera de la BD."""
    priv, pub = generacion_claves()

    with open(RUTA_PRIV_ADMIN, "wb") as f:
        f.write(proteger_con_contrasena(priv_a_bytes(priv), contrasena, AAD_ADMIN))

    with open(RUTA_PUB_ADMIN, "wb") as f:
        f.write(pub_a_bytes(pub))


def crear_clave_log() -> None:
    """CLAVE_LOG: 32 bytes aleatorios (256 bits) de os.urandom, para el HMAC del log."""
    with open(RUTA_CLAVE_LOG, "wb") as f:
        f.write(os.urandom(32))
    # Permisos: solo lectura/escritura del propietario (en Windows tiene efecto limitado)
    os.chmod(RUTA_CLAVE_LOG, 0o600)


def crear_taquillas(cantidad: int) -> None:
    """Da de alta las taquillas 1..cantidad en la BD."""
    for numero in range(1, cantidad + 1):
        crear_taquilla(numero)


def main():
    os.makedirs(CARPETA_DATOS, exist_ok=True)

    # Si ya hay admin, no lo sobrescribimos (perderíamos todas las firmas hechas)
    if os.path.exists(RUTA_PUB_ADMIN):
        print("Ya existe un administrador. Para reiniciar, borra la carpeta data/")
        return

    contrasena = getpass("Contraseña del admin: ")
    fallo = contrasena_robusta(contrasena)
    if fallo != "Correcta":
        print(f"Contraseña no robusta: {fallo}")
        return
    if getpass("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return

    try:
        cantidad = int(input("¿Cuántas taquillas crear? (1-500, por defecto 10): ") or 10)
    except ValueError:
        print("Número no válido")
        return
    if not 1 <= cantidad <= MAX_TAQUILLAS:
        print(f"Debe estar entre 1 y {MAX_TAQUILLAS}")
        return

    crear_claves_admin(contrasena)
    crear_clave_log()
    crear_taquillas(cantidad)
    print("Claves del admin (RSA-3072 + AES-256-GCM), CLAVE_LOG y taquillas creados")


if __name__ == "__main__":
    main()