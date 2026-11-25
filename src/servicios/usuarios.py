"""Lógica de usuarios: política de contraseñas, registro y autenticación.

El archivo está dividido en dos capas:

- LÓGICA (crear_cuenta, autenticar): NO usa input() ni print().
    Recibe parámetros, hace el trabajo y, si algo falla, lanza una excepción.
    La pueden reutilizar la consola, la web y los tests.

- CONSOLA (registrar, iniciar_sesion): pide datos con input()/getpass()
    y muestra mensajes con print(). Solo llama a la capa de lógica.

¿Por qué separarlo? Una página web no puede usar input(), y los tests
automáticos tampoco. Si la lógica estuviera mezclada con input/print,
habría que reescribirla para cada interfaz.
"""
import re
from datetime import datetime, timedelta, timezone
from getpass import getpass

from cryptography.exceptions import InvalidTag
from src.servicios.auditoria import registrar_evento
from src.base.criptografia import (hashear, verificar_hash, generacion_claves,
                                   priv_a_bytes, pub_a_bytes, cargar_priv,
                                   proteger_con_contrasena, abrir_con_contrasena)
from src.base.base_datos import (crear_usuario, obtener_usuario, actualizar_intentos,
                                 establecer_bloqueo, obtener_bloqueo)

#numeros de contraseñas fallidas 
MAX_INTENTOS = 5
MINUTOS_BLOQUEO = 15

"""# NUEVO: hash de relleno para el login de usuarios que NO existen.
# Si el usuario no existe, la versión antigua respondía al instante; si existía,
# tardaba (PBKDF2 es lento a propósito). Midiendo el tiempo, un atacante podría
# descubrir qué usuarios existen. Calculando un PBKDF2 "de mentira" en ambos
# casos, el tiempo de respuesta es parecido y no se filtra esa información.
"""
HASH_FALSO = hashear("relleno-no-es-una-contraseña-real")


# NUEVO: excepciones propias.
# No son "clases con lógica": solo son tipos de error con nombre. Sirven
# para que una función AVISE de qué ha ido mal sin imprimir nada, y que
# quien la llame (consola, web, test) decida qué hacer con el aviso.


class CredencialesIncorrectas(Exception):
    """Usuario inexistente, contraseña mala o bloque cifrado manipulado.
    Se usa UN solo tipo para los tres casos a propósito: así no revelamos
    cuál de ellos ha ocurrido."""


class CuentaBloqueada(Exception):
    """La cuenta superó MAX_INTENTOS fallos seguidos."""


class DatosInvalidos(Exception):
    """Usuario o contraseña no cumplen la política, o el usuario ya existe.
    El texto de la excepción explica el motivo y es seguro mostrarlo."""



# VALIDACIONES
def usuario_valido(usuario: str) -> bool:
    #El nombre de usuario cumple el patrón
    return re.fullmatch(r"[A-Za-z0-9_]{3,32}", usuario) is not None


def contrasena_robusta(contrasena: str) -> str:
    """Devuelve 'Correcta' o el motivo concreto por el que no es válida."""
    if len(contrasena) < 8:
        return "Mínimo 8 caracteres"
    if len(contrasena) > 128:
        return "Máximo 128 caracteres"
    if not re.search(r"[a-z]", contrasena):
        return "Falta una minúscula"
    if not re.search(r"[A-Z]", contrasena):
        return "Falta una mayúscula"
    if not re.search(r"\d", contrasena):
        return "Falta un número"
    if not re.search(r"[^\w\s]", contrasena):
        return "Falta un símbolo"
    return "Correcta"


def _aad_priv(usuario: str) -> bytes:
    """El AAD depende del usuario """
    return b"priv:" + usuario.encode("utf-8")


def crear_cuenta(usuario: str, contrasena: str, rol: str = "CLIENTE") -> None:
    """Registra un usuario nuevo.
    No devuelve nada si todo va bien. Lanza DatosInvalidos si el usuario o la
    contraseña no cumplen la política, o si el usuario ya existe."""
    if not usuario_valido(usuario):
        raise DatosInvalidos("Usuario no válido (3-32 caracteres: letras, números o _)")
    fallo = contrasena_robusta(contrasena)
    if fallo != "Correcta":
        raise DatosInvalidos(f"Contraseña no robusta: {fallo}")

    #Hash de la contraseña para comprobarla en el login.
    hash_contrasena = hashear(contrasena)

    #Generamos par de claves RSA-3072 del usuario.
    clave_priv, clave_pub = generacion_claves()

    #Pasamos las claves a bytes (formato PEM), porque tanto AES como la base de datos trabajan con bytes, no con objetos de Python.
    priv_bytes = priv_a_bytes(clave_priv)
    pub_bytes = pub_a_bytes(clave_pub)

    #Ciframos la clave privada con AES-GCM. La función proteger_con_contrasena genera una sal nueva, distinta de la del hash
    priv_cifrada = proteger_con_contrasena(priv_bytes, contrasena, _aad_priv(usuario))

    #Guardamos en la BD. La firma queda en NULL = "pendiente de que el admin firme". 
    #Si el usuario ya existía, crear_usuario devuelve False.
    if not crear_usuario(usuario, hash_contrasena, priv_cifrada, pub_bytes, rol):
        raise DatosInvalidos("Ese usuario ya existe")


def _ahora_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def autenticar(usuario: str, contrasena: str):
    """Comprueba las credenciales.
    Si son correctas devuelve (usuario, rol, clave_privada).
    La clave privada solo vive en memoria.
    Si no, lanza CredencialesIncorrectas o CuentaBloqueada."""

    fila = obtener_usuario(usuario)

    # Usuario inexistente: gastamos el mismo tiempo y damos el mismo error
    if fila is None:
        verificar_hash(contrasena, HASH_FALSO)
        raise CredencialesIncorrectas()

    hash_, intentos, priv_cifrada, _pub, rol = fila
    ahora = _ahora_iso()

    # Bloqueo temporal: las fechas ISO en UTC se comparan como texto
    hasta = obtener_bloqueo(usuario)
    if hasta:
        if hasta > ahora:
            raise CuentaBloqueada()
        # El bloqueo ya ha caducado: se reinicia todo y se permite probar de nuevo
        actualizar_intentos(usuario, 0)
        establecer_bloqueo(usuario, None)
        intentos = 0

    # Contraseña incorrecta: se suma un intento y, al llegar al máximo, se bloquea
    if not verificar_hash(contrasena, hash_):
        intentos += 1
        actualizar_intentos(usuario, intentos)
        if intentos >= MAX_INTENTOS:
            fin = datetime.now(timezone.utc) + timedelta(minutes=MINUTOS_BLOQUEO)
            establecer_bloqueo(usuario, fin.isoformat(timespec="seconds"))
        raise CredencialesIncorrectas()

    # Abrir la privada con AES-GCM; si está manipulada lanza InvalidTag
    try:
        priv_bytes = abrir_con_contrasena(priv_cifrada, contrasena, _aad_priv(usuario))
    except InvalidTag:
        raise CredencialesIncorrectas()

    actualizar_intentos(usuario, 0)
    return usuario, rol, cargar_priv(priv_bytes)


def registrar():
    """Registro interactivo por consola."""
    usuario = input("Nombre de usuario:\n").strip()   # strip quita espacios sobrantes
    contrasena = getpass("Contraseña: ")              # getpass no muestra lo que se escribe
    if getpass("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return
    try:
        crear_cuenta(usuario, contrasena)
        print("Registro correcto, pendiente de aprobación del administrador")
    except DatosInvalidos as e:
        # El texto de la excepción ya explica el motivo ("Falta un número"...)
        print(e)


def iniciar_sesion():
    """Login interactivo. Devuelve (usuario, rol, clave_privada) o None."""
    usuario = input("Nombre de usuario:\n").strip()
    contrasena = getpass("Contraseña: ")
    try:
        sesion = autenticar(usuario, contrasena)
        print("Login correcto")
        return sesion
    except CuentaBloqueada:
        print(f"Cuenta bloqueada. Vuelve a intentarlo en {MINUTOS_BLOQUEO} minutos")
    except CredencialesIncorrectas:
        # Mismo mensaje para usuario inexistente, contraseña mala o BD manipulada
        print("Credenciales incorrectas")
    return None