import re
from getpass import getpass
from cryptography.exceptions import InvalidTag

from src.base.criptografia import (hashear, verificar_hash, generacion_claves, priv_a_bytes,
                                   pub_a_bytes, cargar_priv, proteger_con_contrasena,
                                   abrir_con_contrasena)
from src.base.base_datos import crear_usuario, obtener_usuario, actualizar_intentos

MAX_INTENTOS = 5
AAD_PRIV = b"clave-privada-de-usuario"   # "Ata el cifrado a 'clave privada de usuario'"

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
    if "|" in usuario: #Es el separador de la firma
        print("Nombre de usuario no válido")
        return

    contrasena = getpass("Contraseña: ") #ocultar contraseña

    fallo = contrasena_robusta(contrasena)

    if fallo != "Correcta":
        print(f"Contraseña no robusta: {fallo}")
        return

    if getpass("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return

    hash_contrasena=hashear(contrasena)
    clave_priv, clave_public=generacion_claves()
    #Pasamos a bytes las claves ya que AES y firma trabajan con bytes
    clave_priv_bytes=priv_a_bytes(clave_priv)
    clave_public_bytes=pub_a_bytes(clave_public)

    # firma = NULL y estado = 'pendiente' (se genera en la base de datos es un valor fijo que luego cambia) el admin firma después desde la consola
    if crear_usuario(usuario, hash_contrasena, proteger_con_contrasena(clave_priv_bytes, contrasena, AAD_PRIV), clave_public_bytes):
        print("Registro correcto, pendiente de aprobación del administrador")
    else:
        print("No se pudo completar el registro")


def iniciar_sesion():
    usuario = input("Nombre de usuario:\n").strip()
    contrasena = getpass("Contraseña: ")

    fila = obtener_usuario(usuario)

    if fila is None:
        print("Credenciales incorrectas")
        return None

    hash_, intentos, clave_priv, clave_public, rol = fila

    #Comprueba si la cuenta está bloqueada
    if intentos >= MAX_INTENTOS:
        print("Cuenta bloqueada por demasiados intentos fallidos")
        return None

    #Comprueba la contraseña
    if not verificar_hash(contrasena, hash_):
        #Si la contraseña es incorrecta suma un intento
        actualizar_intentos(usuario, intentos + 1)
        print("Credenciales incorrectas")
        return None
    
    try:
        priv_bytes = abrir_con_contrasena(clave_priv, contrasena, AAD_PRIV)
    except InvalidTag:
        print("Clave privada corrupta o manipulada")
        return None

    actualizar_intentos(usuario, 0)
    print("Login correcto")
    return usuario, rol, cargar_priv(priv_bytes)

