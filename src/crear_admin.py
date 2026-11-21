
from getpass import getpass

from src.auth import contrasena_robusta
from src.crypto_utils import hashear_password
from src.storage import crear_usuario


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


if __name__ == "__main__":
    main()
