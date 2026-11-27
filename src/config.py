"""
Configuración central del proyecto: rutas de ficheros y constantes.
"""
import os

CARPETA_DATOS = "data"

# Base de datos SQLite
RUTA_DB = os.path.join(CARPETA_DATOS, "cryptolocker.db")

# Claves RSA-3072 del administrador (guardadas fuera de la BD)
RUTA_PRIV_ADMIN = os.path.join(CARPETA_DATOS, "admin_priv.enc")
RUTA_PUB_ADMIN = os.path.join(CARPETA_DATOS, "admin_pub.pem")

# Clave secreta HMAC-SHA256 del historial de auditoría
RUTA_CLAVE_LOG = os.path.join(CARPETA_DATOS, "clave_log.key")

# Datos asociados (AAD) para el cifrado AES-GCM de la clave privada del admin
AAD_ADMIN = b"clave-privada-de-administrador"