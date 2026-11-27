"""
Lógica de usuarios: validación de contraseñas, registro y autenticación.
"""
import re
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidTag

from src.base.criptografia import (hashear, verificar_hash, generacion_claves,
                                   priv_a_bytes, pub_a_bytes, cargar_priv,
                                   proteger_con_contrasena, abrir_con_contrasena)
from src.base.base_datos import (crear_usuario, obtener_usuario, actualizar_intentos,
                                 establecer_bloqueo, obtener_bloqueo)

MAX_INTENTOS = 5
MINUTOS_BLOQUEO = 15

# Hash de relleno para igualar el tiempo de respuesta cuando el usuario no existe
HASH_FALSO = hashear("relleno-no-es-una-contraseña-real")


class CredencialesIncorrectas(Exception):
    """Usuario inexistente, contraseña incorrecta o clave privada alterada."""


class CuentaBloqueada(Exception):
    """La cuenta ha superado el máximo de intentos fallidos seguidos."""


class DatosInvalidos(Exception):
    """Usuario o contraseña no válidos, o el nombre de usuario ya existe."""


# VALIDACIONES

def usuario_valido(usuario: str) -> bool:
    """Comprueba que el nombre de usuario tenga entre 3 y 32 caracteres válidos."""
    return re.fullmatch(r"[A-Za-z0-9_]{3,32}", usuario) is not None


def contrasena_robusta(contrasena: str) -> str:
    """Devuelve 'Correcta' o el motivo por el que no cumple la política."""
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
    """Datos asociados (AAD) ligados al usuario para el cifrado AES-GCM."""
    return b"priv:" + usuario.encode("utf-8")


def crear_cuenta(usuario: str, contrasena: str, rol: str = "CLIENTE") -> None:
    """Valida los datos, genera el par RSA-3072 y guarda el nuevo usuario en la BD."""
    if not usuario_valido(usuario):
        raise DatosInvalidos("Usuario no válido (3-32 caracteres: letras, números o _)")
    fallo = contrasena_robusta(contrasena)
    if fallo != "Correcta":
        raise DatosInvalidos(f"Contraseña no robusta: {fallo}")

    hash_contrasena = hashear(contrasena)
    clave_priv, clave_pub = generacion_claves()

    priv_bytes = priv_a_bytes(clave_priv)
    pub_bytes = pub_a_bytes(clave_pub)

    # Cifra la clave privada con AES-GCM derivado de la contraseña del usuario
    priv_cifrada = proteger_con_contrasena(priv_bytes, contrasena, _aad_priv(usuario))

    if not crear_usuario(usuario, hash_contrasena, priv_cifrada, pub_bytes, rol):
        raise DatosInvalidos("Ese usuario ya existe")


def _ahora_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def autenticar(usuario: str, contrasena: str):
    """Verifica las credenciales y devuelve (usuario, rol, clave_privada).
    Lanza CredencialesIncorrectas o CuentaBloqueada si falla."""
    fila = obtener_usuario(usuario)

    if fila is None:
        verificar_hash(contrasena, HASH_FALSO)
        raise CredencialesIncorrectas()

    hash_, intentos, priv_cifrada, _pub, rol = fila
    ahora = _ahora_iso()

    hasta = obtener_bloqueo(usuario)
    if hasta:
        if hasta > ahora:
            raise CuentaBloqueada()
        actualizar_intentos(usuario, 0)
        establecer_bloqueo(usuario, None)
        intentos = 0

    if not verificar_hash(contrasena, hash_):
        intentos += 1
        actualizar_intentos(usuario, intentos)
        if intentos >= MAX_INTENTOS:
            fin = datetime.now(timezone.utc) + timedelta(minutes=MINUTOS_BLOQUEO)
            establecer_bloqueo(usuario, fin.isoformat(timespec="seconds"))
        raise CredencialesIncorrectas()

    try:
        priv_bytes = abrir_con_contrasena(priv_cifrada, contrasena, _aad_priv(usuario))
    except InvalidTag:
        raise CredencialesIncorrectas()

    actualizar_intentos(usuario, 0)
    return usuario, rol, cargar_priv(priv_bytes)