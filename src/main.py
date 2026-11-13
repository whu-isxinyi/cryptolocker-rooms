import re
import bcrypt
from src.storage.database import crear_usuario, obtener_usuario, actualizar_intentos


def registrar():
    usuario = input("Nombre de usuario:\n")
    contrasena = input("Contraseña:\n")
    fallo = contrasena_robusta(contrasena)
    if not fallo == "Correcta":
        print(f"Contraseña no robusta: {fallo}")
        return
    if input("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return
    if crear_usuario(usuario, hashear(contrasena)):
        print("Registro correcto")
    else:
        print("No se pudo completar el registro")


def iniciar_sesion():
    usuario = input("Nombre de usuario:\n")
    contrasena = input("Contraseña:\n")
    fila = obtener_usuario(usuario)
    if fila is None:
        print("Credenciales incorrectas")
        return None
    hash_, intentos = fila
    if verificar(contrasena, hash_):
        print("Login correcto")
        # solicitar_locker(usuario) hay que generar token
        return usuario
    print("Credenciales incorrectas")
    return None


def contrasena_robusta(contrasena: str) -> str:
    # Devuelve el fallo si hay fallo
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
    # bcrypt solo usa los primeros 72 bytes de la contraseña
    if len(contrasena.encode("utf-8")) > 72:
        return "Máximo 72 bytes"
    return "Correcta"


def hashear(contrasena: str) -> bytes:
    # Genera sal aleatoria (gensalt) y devuelve el hash
    return bcrypt.hashpw(contrasena.encode("utf-8"), bcrypt.gensalt())


def verificar(contrasena: str, hash_guardado: bytes) -> bool:
    try:
        return bcrypt.checkpw(contrasena.encode("utf-8"), hash_guardado)
    except ValueError:
        return False



while True:
    opcion = input("Hola, seleccione una opción para continuar:\n1) Registrarse\n2) Iniciar sesión\n3) Salir\nSelecciona número: ")
    if opcion == "1":
        registrar()
    elif opcion == "2":
        usuario = iniciar_sesion()
        if usuario:
            print(f"Bienvenido, {usuario}")
    elif opcion == "3":
        break
    else:
        print("Opción no válida")