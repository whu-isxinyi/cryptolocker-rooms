"""Reserva de taquillas, visualización del código y apertura.

Aquí se juntan cuatro técnicas:
  - Firma RSA-PSS (se verifica la clave pública del usuario antes de usarla)
  - RSA-OAEP     (el código se cifra para que SOLO el usuario lo lea)
  - PBKDF2       (hash del código, para que la taquilla lo compruebe sin descifrar)
  - Anti-replay  (código de un solo uso, caducidad y máximo 3 intentos)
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

HORAS_RESERVA = 24          # duración de una reserva
MAX_INTENTOS_CODIGO = 3     # intentos de teclear el código antes de bloquear
LONGITUD_CODIGO = 8         # dígitos del código


class ReservaError(Exception):
    """Error de negocio al reservar o abrir. El mensaje es seguro de mostrar."""


def _ahora() -> datetime:
    """Hora actual en UTC (evita líos de zonas horarias y verano/invierno)."""
    return datetime.now(timezone.utc)


def _iso(fecha: datetime) -> str:
    """Fecha como texto ISO. Con el mismo formato siempre, se pueden
    comparar como texto con < y > (por eso la BD puede hacerlo)."""
    return fecha.isoformat(timespec="seconds")


def reservar(usuario: str) -> int:
    """Reserva una taquilla durante 24 h. Devuelve su número."""
    ahora = _iso(_ahora())

    # 1) Una reserva vigente por usuario
    if reserva_activa(usuario, ahora):
        raise ReservaError("Ya tienes una reserva vigente")

    # 2) VERIFICAR LA FIRMA de la clave pública del usuario (firmas.py).
    #    Si alguien la cambió en la BD o aún no está firmada, se ABORTA aquí:
    #    nunca ciframos un código con una clave en la que no podemos confiar.
    try:
        pub = pub_verificada(usuario)
    except ClaveNoConfiable as e:
        registrar_evento(f"RESERVA_RECHAZADA usuario={usuario} motivo=firma")
        raise ReservaError(str(e))

    # 3) Buscar taquilla libre
    taquilla = taquilla_libre(ahora)
    if taquilla is None:
        raise ReservaError("No hay taquillas libres")

    # 4) Código de 8 dígitos con 'secrets' (aleatorio criptográfico).
    #    randbelow(10**8) da 0..99999999; ':08d' rellena con ceros a la izquierda
    #    para que "42" sea "00000042" (si no, habría códigos más cortos).
    codigo = f"{secrets.randbelow(10 ** LONGITUD_CODIGO):0{LONGITUD_CODIGO}d}"

    # 5) Guardamos DOS cosas distintas del código:
    #    a) cifrado con RSA-OAEP y la pública del usuario -> solo él puede verlo
    codigo_cifrado = cifrar_rsa(pub, codigo.encode("utf-8"))
    #    b) hash PBKDF2 con sal -> la taquilla comprueba sin poder descifrar
    hash_codigo = hashear(codigo)

    caduca = _iso(_ahora() + timedelta(hours=HORAS_RESERVA))
    crear_reserva(usuario, taquilla, codigo_cifrado, hash_codigo, caduca)

    # En el log va la taquilla, NUNCA el código
    registrar_evento(f"RESERVA usuario={usuario} taquilla={taquilla}")
    return taquilla


"""def ver_codigo(usuario: str, clave_privada) -> tuple:"""
"""Descifra el código con la privada del usuario (que está en memoria
desde el login). Devuelve (taquilla, código)."""
"""fila = reserva_activa(usuario, _iso(_ahora()))
if fila is None:
    raise ReservaError("No tienes ninguna reserva vigente")

# fila = (id, taquilla, codigo_cifrado, hash_codigo, caduca_en, usado, intentos)
taquilla, codigo_cifrado = fila[1], fila[2]
try:
    codigo = descifrar_rsa(clave_privada, codigo_cifrado).decode("utf-8")
except ValueError:
    # OAEP lanza ValueError si el dato fue alterado: se rechaza
    registrar_evento(f"CODIGO_NO_DESCIFRABLE usuario={usuario}")
    raise ReservaError("El código almacenado no se puede descifrar")

registrar_evento(f"CODIGO_CONSULTADO usuario={usuario} taquilla={taquilla}")
return taquilla, codigo"""

def ver_codigo(usuario: str, clave_privada) -> tuple:
    """Descifra el código con la privada del usuario.
    Devuelve (taquilla, codigo, usado)."""
    fila = reserva_activa(usuario, _iso(_ahora()))
    if fila is None:
        raise ReservaError("No tienes ninguna reserva vigente")

    # fila = (id, taquilla, codigo_cifrado, hash_codigo, caduca_en, usado, intentos)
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
    """Genera un nuevo código de 8 dígitos para la reserva activa del usuario."""
    fila = reserva_activa(usuario, _iso(_ahora()))
    if fila is None:
        raise ReservaError("No tienes ninguna reserva vigente")

    id_reserva, taquilla = fila[0], fila[1]

    try:
        pub = pub_verificada(usuario)
    except ClaveNoConfiable as e:
        raise ReservaError(str(e))

    nuevo_codigo = f"{secrets.randbelow(10 ** LONGITUD_CODIGO):0{LONGITUD_CODIGO}d}"
    nuevo_cifrado = cifrar_rsa(pub, nuevo_codigo.encode("utf-8"))
    nuevo_hash = hashear(nuevo_codigo)

    regenerar_codigo_bd(id_reserva, nuevo_cifrado, nuevo_hash)
    registrar_evento(f"CODIGO_REGENERADO usuario={usuario} taquilla={taquilla}")
    return taquilla

def abrir_por_codigo(codigo: str) -> int:
    """Valida el código de 8 dígitos contra las reservas activas usando PBKDF2,
    lo invalida (usado=1) y devuelve el número de taquilla."""
    if not codigo or not codigo.isdigit() or len(codigo) != LONGITUD_CODIGO:
        raise ReservaError(f"El código debe tener {LONGITUD_CODIGO} dígitos.")

    ahora = _iso(_ahora())
    reservas = listar_reservas_activas(ahora)

    coincidencia = None
    for fila in reservas:
        # fila = (id, taquilla, hash_codigo, caduca_en, usado, intentos, activa)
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

"""def abrir(taquilla: int, codigo: str) -> bool:"""
"""Lo usa el TERMINAL de la taquilla (no hay sesión ni clave privada).
Devuelve True si se abre; si no, lanza ReservaError."""
"""fila = reserva_de_taquilla(taquilla)
if fila is None:
    raise ReservaError("Taquilla sin reserva")

id_reserva, hash_codigo, caduca_en, usado, intentos, activa = fila

# El ORDEN de estas comprobaciones importa:
# 1) ¿Activa y no caducada? (fechas ISO se comparan como texto)
if not activa or caduca_en <= _iso(_ahora()):
    raise ReservaError("Reserva caducada o inactiva")
# 2) ¿Ya usada? -> protección contra REPLAY
if usado:
    registrar_evento(f"APERTURA_REPLAY taquilla={taquilla}")
    raise ReservaError("Código ya utilizado")
# 3) ¿Demasiados intentos? -> protección contra FUERZA BRUTA (10^8 posibilidades)
if intentos >= MAX_INTENTOS_CODIGO:
    raise ReservaError("Demasiados intentos: taquilla bloqueada")

# 4) Validamos el formato y comparamos el hash (PBKDF2, tiempo constante).
#    Si falla, sumamos un intento ANTES de responder.
formato_ok = codigo.isdigit() and len(codigo) == LONGITUD_CODIGO
if not formato_ok or not verificar_hash(codigo, hash_codigo):
    actualizar_reserva(id_reserva, intentos=intentos + 1)
    registrar_evento(f"APERTURA_FALLIDA taquilla={taquilla} intento={intentos + 1}")
    raise ReservaError("Código incorrecto")

# 5) Éxito: se marca como usado (un solo uso) y se abre
actualizar_reserva(id_reserva, usado=1)
registrar_evento(f"APERTURA_OK taquilla={taquilla}")
return True"""


def devolver(usuario: str) -> None:
    """Libera la taquilla antes de las 24 h; el código deja de valer."""
    fila = reserva_activa(usuario, _iso(_ahora()))
    if fila is None:
        raise ReservaError("No tienes ninguna reserva vigente")
    actualizar_reserva(fila[0], activa=0)
    registrar_evento(f"DEVOLUCION usuario={usuario} taquilla={fila[1]}")