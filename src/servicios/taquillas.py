"""
Reserva de taquillas, consulta del código cifrado y apertura en terminal.
"""
import secrets
from datetime import datetime, timedelta, timezone

from src.base.base_datos import (actualizar_reserva, crear_reserva,
                                 listar_reservas_activas,
                                 regenerar_codigo_bd, reserva_activa,
                                 reserva_de_taquilla, taquilla_libre)
from src.base.criptografia import cifrar_rsa, descifrar_rsa, hashear, verificar_hash
from src.servicios.firmas import pub_verificada, ClaveNoConfiable
from src.servicios.auditoria import registrar_evento

HORAS_RESERVA = 24
MAX_INTENTOS_CODIGO = 3
LONGITUD_CODIGO = 8


class ReservaError(Exception):
    """Error de negocio al reservar o abrir una taquilla."""


def _ahora() -> datetime:
    """Hora actual en UTC."""
    return datetime.now(timezone.utc)


def _iso(fecha: datetime) -> str:
    """Formatea una fecha en texto ISO-8601 (UTC)."""
    return fecha.isoformat(timespec="seconds")


def _generar_codigo() -> str:
    """Genera un PIN numérico aleatorio de 8 dígitos."""
    return f"{secrets.randbelow(10 ** LONGITUD_CODIGO):0{LONGITUD_CODIGO}d}"


def reservar(usuario: str) -> int:
    """Reserva una taquilla libre durante 24 h para el usuario. Devuelve su número."""
    ahora = _iso(_ahora())

    if reserva_activa(usuario, ahora):
        raise ReservaError("Ya tienes una reserva vigente")

    try:
        pub = pub_verificada(usuario)
    except ClaveNoConfiable as e:
        registrar_evento(f"RESERVA_RECHAZADA usuario={usuario} motivo=firma")
        raise ReservaError(str(e))

    taquilla = taquilla_libre(ahora)
    if taquilla is None:
        raise ReservaError("No hay taquillas libres")

    codigo = _generar_codigo()
    # Cifrado con RSA-OAEP para el usuario y hasheado con PBKDF2 para la verificación en taquilla
    codigo_cifrado = cifrar_rsa(pub, codigo.encode("utf-8"))
    hash_codigo = hashear(codigo)

    caduca = _iso(_ahora() + timedelta(hours=HORAS_RESERVA))
    crear_reserva(usuario, taquilla, codigo_cifrado, hash_codigo, caduca)

    registrar_evento(f"RESERVA usuario={usuario} taquilla={taquilla}")
    return taquilla


def ver_codigo(usuario: str, clave_privada) -> tuple:
    """Descifra el código con la clave privada del usuario.
    Devuelve (taquilla, codigo, usado)."""
    fila = reserva_activa(usuario, _iso(_ahora()))
    if fila is None:
        raise ReservaError("No tienes ninguna reserva vigente")

    taquilla, codigo_cifrado, usado = fila[1], fila[2], bool(fila[5])

    if usado:
        return taquilla, None, True

    try:
        codigo = descifrar_rsa(clave_privada, codigo_cifrado).decode("utf-8")
    except ValueError:
        registrar_evento(f"CODIGO_NO_DESCIFRABLE usuario={usuario}")
        raise ReservaError("El código almacenado no se puede descifrar")

    registrar_evento(f"CODIGO_CONSULTADO usuario={usuario} taquilla={taquilla}")
    return taquilla, codigo, False


def regenerar_codigo(usuario: str) -> int:
    """Genera un código nuevo para la reserva vigente y reinicia sus contadores."""
    fila = reserva_activa(usuario, _iso(_ahora()))
    if fila is None:
        raise ReservaError("No tienes ninguna reserva vigente")

    id_reserva, taquilla = fila[0], fila[1]

    try:
        pub = pub_verificada(usuario)
    except ClaveNoConfiable as e:
        raise ReservaError(str(e))

    nuevo_codigo = _generar_codigo()
    nuevo_cifrado = cifrar_rsa(pub, nuevo_codigo.encode("utf-8"))
    nuevo_hash = hashear(nuevo_codigo)

    regenerar_codigo_bd(id_reserva, nuevo_cifrado, nuevo_hash)
    registrar_evento(f"CODIGO_REGENERADO usuario={usuario} taquilla={taquilla}")
    return taquilla


def abrir(taquilla: int, codigo: str) -> bool:
    """Valida el código introducido en el terminal de una taquilla concreta."""
    fila = reserva_de_taquilla(taquilla)
    if fila is None:
        raise ReservaError("Taquilla sin reserva")

    id_reserva, hash_codigo, caduca_en, usado, intentos, activa = fila

    if not activa or caduca_en <= _iso(_ahora()):
        raise ReservaError("Reserva caducada o inactiva")

    if intentos >= MAX_INTENTOS_CODIGO:
        registrar_evento(f"APERTURA_BLOQUEADA taquilla={taquilla}")
        raise ReservaError("Demasiados intentos: taquilla bloqueada")

    formato_ok = codigo.isdigit() and len(codigo) == LONGITUD_CODIGO
    if not formato_ok or not verificar_hash(codigo, hash_codigo):
        actualizar_reserva(id_reserva, intentos=intentos + 1)
        registrar_evento(f"APERTURA_FALLIDA taquilla={taquilla} intento={intentos + 1}")
        raise ReservaError("Código incorrecto")

    if usado:
        registrar_evento(f"APERTURA_REPLAY taquilla={taquilla}")
        raise ReservaError("Código ya utilizado")

    actualizar_reserva(id_reserva, usado=1)
    registrar_evento(f"APERTURA_OK taquilla={taquilla}")
    return True


def abrir_por_codigo(codigo: str) -> int:
    """Busca el código entre las reservas vigentes y devuelve el número de taquilla."""
    if not codigo or not codigo.isdigit() or len(codigo) != LONGITUD_CODIGO:
        raise ReservaError(f"El código debe tener {LONGITUD_CODIGO} dígitos.")

    ahora = _iso(_ahora())
    reservas = listar_reservas_activas(ahora)

    coincidencia = None
    for fila in reservas:
        if verificar_hash(codigo, fila[2]):
            coincidencia = fila
            break

    if coincidencia is None:
        registrar_evento("APERTURA_FALLIDA codigo_incorrecto")
        raise ReservaError("Código incorrecto o reserva caducada.")

    id_reserva, taquilla, _, caduca_en, usado, intentos, activa = coincidencia

    if usado:
        registrar_evento(f"APERTURA_REPLAY taquilla={taquilla}")
        raise ReservaError("Código ya utilizado. Genera uno nuevo en tu panel.")

    if intentos >= MAX_INTENTOS_CODIGO:
        raise ReservaError("Demasiados intentos: taquilla bloqueada.")

    actualizar_reserva(id_reserva, usado=1)
    registrar_evento(f"APERTURA_OK taquilla={taquilla}")
    return taquilla


def devolver(usuario: str) -> None:
    """Libera la taquilla antes de que caduque la reserva."""
    fila = reserva_activa(usuario, _iso(_ahora()))
    if fila is None:
        raise ReservaError("No tienes ninguna reserva vigente")
    actualizar_reserva(fila[0], activa=0)
    registrar_evento(f"DEVOLUCION usuario={usuario} taquilla={fila[1]}")