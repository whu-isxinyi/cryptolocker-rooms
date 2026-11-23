"""El admin revisa los usuarios pendientes y firma sus claves públicas."""
from getpass import getpass
from cryptography.exceptions import InvalidTag

from src.base.criptografia import cargar_priv, abrir_con_contrasena, firmar, datos_a_firmar
from src.base.base_datos import listar_pendientes, guardar_firma
from src.consola_admin.crear_admin import AAD_ADMIN, RUTA_PRIV


def cargar_priv_admin():
    contrasena = getpass("Contraseña del admin: ") #para firmar el daminitrador tiene que poenr la contraseña
    try:
        with open(RUTA_PRIV, "rb") as f:
            return cargar_priv(abrir_con_contrasena(f.read(), contrasena, AAD_ADMIN))
    except (InvalidTag, FileNotFoundError):
        print("Contraseña incorrecta, fichero manipulado o claves sin crear")
        return None


def firmar_pendientes():
    pendientes = listar_pendientes()
    if not pendientes:
        print("No hay solicitudes pendientes")
        return
    priv_admin = cargar_priv_admin()
    if priv_admin is None:
        return
    for usuario, pub_bytes in pendientes:
        #forma de que el administrador tiene para firmar hay que meter algo mas la ia dice una huella
        print(f"\nUsuario: {usuario}")
        if input("¿Firmar? (s/n): ").strip().lower() != "s":
            continue
        guardar_firma(usuario, firmar(priv_admin, datos_a_firmar(usuario, pub_bytes)))
        print("Firmada")