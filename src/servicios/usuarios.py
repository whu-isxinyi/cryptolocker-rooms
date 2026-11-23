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
    priv_bytes = clave_priv.private_bytes(
        encoding=serialization.Encoding.PEM, #preguntar si PEM o DER
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = clave_public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    clave_AES=hashear(contrasena)



    #queda firmar la clave publica aqui

    if crear_usuario(usuario, hash_contrasena, clave_AES[16:]+cifrado_AES(clave_priv, clave_AES[:16], None), clave_public):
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

    hash_, intentos, clave_priv, clave_public, rol = fila

    #Comprueba si la cuenta está bloqueada
    if intentos >= MAX_INTENTOS:
        print("Cuenta bloqueada por demasiados intentos fallidos")
        return None

    #Comprueba la contraseña
    if verificar_hash(contrasena, hash_):
        actualizar_intentos(usuario, 0)
        print("Login correcto")
 
    else:
        #Si la contraseña es incorrecta suma un intento
        actualizar_intentos(usuario, intentos + 1)
        print("Credenciales incorrectas")
        return None
    
    clave_AES= derivar_clave(contrasena, clave_priv[:16])
    clave_priv_descifrada=descifrado_AES(clave_AES, clave_priv[16:], None)
    return usuario, rol, clave_priv_descifrada

