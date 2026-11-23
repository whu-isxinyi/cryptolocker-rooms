from src.base.criptografia import cargar_pub, verificar_firma, datos_a_firmar
from src.base.base_datos import obtener_pub_y_firma
from src.consola_admin.crear_admin import RUTA_PUB

#comprobacion de la web de si esta firmada la clave publica
def pub_verificada(usuario: str):
    """Clave pública lista para cifrar, o None si no se puede confiar en ella.
    Se comprueba la FIRMA, no la columna 'estado'."""
    fila = obtener_pub_y_firma(usuario)
    if fila is None:
        return None
    pub_bytes, firma = fila
    if not firma:
        print("Tu cuenta está pendiente de aprobación del administrador")
        return None
    try:
        with open(RUTA_PUB, "rb") as f:
            pub_admin = cargar_pub(f.read())
    except FileNotFoundError:
        print("Falta la clave pública del administrador")
        return None
    if not verificar_firma(pub_admin, firma, datos_a_firmar(usuario, pub_bytes)):
        print("Error de seguridad: la clave pública no es de confianza")
        return None
    return cargar_pub(pub_bytes) #devuelve la clave publica