"""
Comprobación de firma de la clave pública del usuario con la clave del administrador.
"""
from src.config import RUTA_PUB_ADMIN
from src.base.criptografia import cargar_pub, verificar_firma, datos_a_firmar
from src.base.base_datos import obtener_pub_y_firma


class ClaveNoConfiable(Exception):
    """La clave pública no tiene una firma válida del administrador."""


def pub_verificada(usuario: str):
    """Devuelve la clave pública del usuario si su firma RSA-PSS es válida,
    o lanza ClaveNoConfiable en caso contrario."""
    fila = obtener_pub_y_firma(usuario)
    if fila is None:
        raise ClaveNoConfiable("Usuario no encontrado")

    pub_bytes, firma = fila
    if not firma:
        raise ClaveNoConfiable("Cuenta pendiente de aprobación del administrador")

    # Se lee desde disco (fuera de la BD) para evitar manipulaciones en SQLite
    try:
        with open(RUTA_PUB_ADMIN, "rb") as f:
            pub_admin = cargar_pub(f.read())
    except FileNotFoundError:
        raise ClaveNoConfiable("Falta la clave pública del administrador")
    except ValueError:
        raise ClaveNoConfiable("La clave pública del administrador no es válida")

    if not verificar_firma(pub_admin, firma, datos_a_firmar(usuario, pub_bytes)):
        raise ClaveNoConfiable("Firma inválida: la clave pública no es de confianza")

    return cargar_pub(pub_bytes)