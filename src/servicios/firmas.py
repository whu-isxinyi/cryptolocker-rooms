"""Comprobación de que la clave pública de un usuario es de confianza."""
from src.config import RUTA_PUB_ADMIN
from src.base.criptografia import cargar_pub, verificar_firma, datos_a_firmar
from src.base.base_datos import obtener_pub_y_firma


class ClaveNoConfiable(Exception):
    """La clave pública no tiene firma válida del admin. Mensaje seguro de mostrar."""


def pub_verificada(usuario: str):
    """Devuelve la clave pública (objeto) lista para cifrar, o lanza ClaveNoConfiable.
    Se comprueba la FIRMA con la pública del admin (fichero), no un campo 'estado':
    así, si alguien cambia la clave en la BD, la firma deja de cuadrar."""
    fila = obtener_pub_y_firma(usuario)
    if fila is None:
        raise ClaveNoConfiable("Usuario no encontrado")

    pub_bytes, firma = fila
    if not firma:
        raise ClaveNoConfiable("Cuenta pendiente de aprobación del administrador")

    try:
        with open(RUTA_PUB_ADMIN, "rb") as f:
            pub_admin = cargar_pub(f.read())      # ancla de confianza, fuera de la BD
    except FileNotFoundError:
        raise ClaveNoConfiable("Falta la clave pública del administrador")

    if not verificar_firma(pub_admin, firma, datos_a_firmar(usuario, pub_bytes)):
        raise ClaveNoConfiable("Firma inválida: la clave pública no es de confianza")

    return cargar_pub(pub_bytes)