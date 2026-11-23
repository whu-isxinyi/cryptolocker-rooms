# Modulo de registro de eventos (logs) protegido mediante etiquetas HMAC.
# tag_n = HMAC-SHA256( CLAVE_LOG , fecha | evento | tag_(n-1) )

"""Auditoría: historial de eventos con HMAC-SHA256 encadenado.

Cada línea guarda: fecha, evento y una etiqueta (tag) calculada así:
    tag_n = HMAC-SHA256(CLAVE_LOG, fecha | evento | tag_(n-1))
Como cada tag incluye el anterior, forman una CADENA: tocar una línea
rompe todas las siguientes. NUNCA se escriben secretos en el evento
(ni contraseñas, ni códigos de taquilla, ni claves).
"""
import hmac
from datetime import datetime, timezone

from src.config import RUTA_CLAVE_LOG
from src.base.criptografia import calcular_hmac
from src.base.base_datos import ultimo_tag, insertar_evento, leer_auditoria

# Tag "anterior" de la primera línea del log (no hay línea previa):
# 32 bytes a cero, el mismo tamaño que un HMAC-SHA256.
TAG_INICIAL = b"\x00" * 32


class AuditoriaError(Exception):
    """No se puede usar la auditoría (falta CLAVE_LOG o es inválida)."""


def _leer_clave_log() -> bytes:
    """Lee CLAVE_LOG del fichero (se genera en crear_admin.py)."""
    try:
        with open(RUTA_CLAVE_LOG, "rb") as f:
            clave = f.read()
    except FileNotFoundError:
        # Si no hay clave, NO seguimos en silencio: un log sin proteger
        # es peor que un error visible.
        raise AuditoriaError("Falta CLAVE_LOG: ejecuta crear_admin primero")
    if len(clave) != 32:
        raise AuditoriaError("CLAVE_LOG inválida (debe tener 32 bytes)")
    return clave


def _datos_a_autenticar(fecha: str, evento: str, tag_anterior: bytes) -> bytes:
    """Lo que entra en el HMAC: fecha | evento | tag anterior.
    El tag anterior (32 bytes fijos) va al final, así que no hay ambigüedad."""
    return fecha.encode("utf-8") + b"|" + evento.encode("utf-8") + b"|" + tag_anterior


def registrar_evento(evento: str) -> None:
    """Añade una línea al historial con su etiqueta encadenada."""
    clave = _leer_clave_log()
    # Fecha en UTC, formato ISO (sin '|', así no interfiere con el separador)
    fecha = datetime.now(timezone.utc).isoformat(timespec="seconds")
    # Tag de la línea anterior (o el inicial si el log está vacío)
    anterior = ultimo_tag() or TAG_INICIAL
    tag = calcular_hmac(clave, _datos_a_autenticar(fecha, evento, anterior))
    insertar_evento(fecha, evento, tag)


def verificar_cadena():
    """Recalcula toda la cadena y la compara con lo guardado.
    Devuelve (True, nº_líneas) si es íntegra, o (False, nº_de_línea_que_falla).
    """
    clave = _leer_clave_log()
    anterior = TAG_INICIAL
    lineas = leer_auditoria()
    for numero, (fecha, evento, tag_guardado) in enumerate(lineas, start=1):
        esperado = calcular_hmac(clave, _datos_a_autenticar(fecha, evento, anterior))
        # compare_digest: comparación en tiempo constante
        if not hmac.compare_digest(esperado, tag_guardado):
            return False, numero       # esta línea (o la anterior) fue alterada
        # Seguimos con el tag GUARDADO (que ya sabemos que es correcto)
        anterior = tag_guardado
    return True, len(lineas)