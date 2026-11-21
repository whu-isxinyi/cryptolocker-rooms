# Modulo de registro y autenticacion segura de usuarios.

import re
from getpass import getpass

from src.crypto_utils import hashear_password, verificar_password
from src.storage import crear_usuario, obtener_usuario, actualizar_intentos

MAX_INTENTOS = 5

def contrasena_robusta(contrasena: str) -> str:
    # Devuelve "Correcta" o el motivo del fallo
    if len(contrasena) < 8:
        return "Mínimo 8 caracteres"
    if not re.search(r"[a-z]", contrasena):
        return "Falta una minúscula"
    if not re.search(r"[A-Z]", contrasena):
        return "Falta una mayúscula"
    if not re.search(r"\d", contrasena):
        return "Falta un número"
    if not re.search(r"[^\w\s]", contrasena):
        return "Falta un símbolo"

    return "Correcta"


def registrar():
    usuario = input("Nombre de usuario:\n").strip()

    if not usuario:
        print("El nombre de usuario no puede estar vacío")
        return

    contrasena = getpass("Contraseña: ")

    fallo = contrasena_robusta(contrasena)

    if fallo != "Correcta":
        print(f"Contraseña no robusta: {fallo}")
        return

    if getpass("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return

    if crear_usuario(usuario, hashear_password(contrasena)):
        print("Registro correcto")
    else:
        print("No se pudo completar el registro")


def iniciar_sesion():
    usuario = input("Nombre de usuario:\n").strip()
    contrasena = getpass("Contraseña: ")

    fila = obtener_usuario(usuario)

    if fila is None:
        print("Credenciales incorrectas")
        return None

    hash_, intentos, rol = fila

    if verificar_password(contrasena, hash_):
        print("Login correcto")
        return usuario, rol

    print("Credenciales incorrectas")
    return None


def iniciar_sesion():
    usuario = input("Nombre de usuario:\n").strip()
    contrasena = getpass("Contraseña: ")

    fila = obtener_usuario(usuario)

    if fila is None:
        print("Credenciales incorrectas")
        return None

    hash_, intentos, rol = fila

    # Comprobar si la cuenta está bloqueada
    if intentos >= MAX_INTENTOS:
        print("Cuenta bloqueada por demasiados intentos fallidos")
        return None

    # Comprobar la contraseña
    if verificar_password(contrasena, hash_):
        actualizar_intentos(usuario, 0)
        print("Login correcto")
        return usuario, rol

    # Si la contraseña es incorrecta, sumar un intento
    actualizar_intentos(usuario, intentos + 1)
    print("Credenciales incorrectas")
    return None

