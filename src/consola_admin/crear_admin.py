import os
from getpass import getpass

from src.auth import contrasena_robusta
from src.crypto_utils import hashear_password
from src.storage import crear_usuario
from src.base.criptografia import generacion_claves, priv_a_bytes, pub_a_bytes, proteger_con_contrasena

def main():
    usuario = input("Nombre del administrador:\n").strip()

    if not usuario:
        print("El nombre no puede estar vacío")
        return

    contrasena = getpass("Contraseña: ")

    fallo = contrasena_robusta(contrasena)

    if fallo != "Correcta":
        print(f"Contraseña no robusta: {fallo}")
        return

    if getpass("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return

    if crear_usuario(usuario, hashear_password(contrasena), rol="ADMIN"):
        print("Administrador creado")
    else:
        print("No se pudo crear (¿ya existe ese usuario?)")


"""Crea el par de claves del administrador y las guarda en el servidor para usarlas (se ejecuta una sola vez)."""

AAD_ADMIN = b"clave-privada-de-administrador"
RUTA_PRIV = "data/admin_priv.enc"   # privada del admin, cifrada
RUTA_PUB = "data/admin_pub.pem"     # raíz de confianza: dejar en solo lectura


def crear_claves_admin(contrasena: str | None = None):
    os.makedirs("data", exist_ok=True)
    contrasena = contrasena or getpass("Contraseña del admin: ")
    priv, pub = generacion_claves()
    with open(RUTA_PRIV, "wb") as f:
        f.write(proteger_con_contrasena(priv_a_bytes(priv), contrasena, AAD_ADMIN))
    with open(RUTA_PUB, "wb") as f:
        f.write(pub_a_bytes(pub))
    print("Claves del admin creadas") 

if __name__ == "__main__":
    main()
