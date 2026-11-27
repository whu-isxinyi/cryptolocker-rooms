"""
Auditoría: registro de eventos con HMAC-SHA256 encadenado.

Cada entrada guarda fecha, evento y un tag calculado sobre (fecha | evento | tag_anterior),
impidiendo borrar, editar o reordenar registros sin romper la cadena.
"""
import hmac
import threading
from datetime import datetime, timezone

from src.config import RUTA_CLAVE_LOG
from src.base.criptografia import calcular_hmac
from src.base.base_datos import ultimo_tag, insertar_evento, leer_auditoria

TAG_INICIAL = b"\x00" * 32

# Evita condiciones de carrera al leer el último tag e insertar el siguiente
_candado = threading.Lock()


class AuditoriaError(Exception):
    """Error al leer o validar la clave de auditoría."""


def _leer_clave_log() -> bytes:
    """Lee la clave secreta del historial desde disco."""
    try:
        with open(RUTA_CLAVE_LOG, "rb") as f:
            clave = f.read()
    except FileNotFoundError:
        raise AuditoriaError("Falta CLAVE_LOG: ejecuta crear_admin primero")
    if len(clave) != 32:
        raise AuditoriaError("CLAVE_LOG inválida (debe tener 32 bytes)")
    return clave


def _datos_a_autenticar(fecha: str, evento: str, tag_anterior: bytes) -> bytes:
    """Construye el bloque canónico (fecha | evento | tag_anterior) para el HMAC."""
    return fecha.encode("utf-8") + b"|" + evento.encode("utf-8") + b"|" + tag_anterior


def registrar_evento(evento: str) -> None:
    """Añade una línea al historial con su tag HMAC encadenado."""
    clave = _leer_clave_log()
    fecha = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _candado:
        anterior = ultimo_tag() or TAG_INICIAL
        tag = calcular_hmac(clave, _datos_a_autenticar(fecha, evento, anterior))
        insertar_evento(fecha, evento, tag)


def verificar_cadena():
    """Recalcula toda la cadena HMAC.
    Devuelve (True, total_lineas) si es íntegra, o (False, linea_fallo) si está alterada."""
    clave = _leer_clave_log()
    anterior = TAG_INICIAL
    lineas = leer_auditoria()
    for numero, (fecha, evento, tag_guardado) in enumerate(lineas, start=1):
        esperado = calcular_hmac(clave, _datos_a_autenticar(fecha, evento, anterior))
        if not hmac.compare_digest(esperado, tag_guardado):
            return False, numero
        anterior = tag_guardado
    return True, len(lineas)