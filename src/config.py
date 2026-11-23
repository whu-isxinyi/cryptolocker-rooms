"""Configuración central del proyecto: rutas de ficheros y constantes.

Se importa desde cualquier módulo que necesite una ruta, de modo que
si una ruta cambia, solo hay que modificarla aquí.
"""
import os

# Carpeta donde se guarda todo lo que genera la aplicación.
# Está en .gitignore: NUNCA debe subirse a git (contiene claves y la BD).
CARPETA_DATOS = "data"

# Base de datos SQLite con usuarios, taquillas, reservas y auditoría.
RUTA_DB = os.path.join(CARPETA_DATOS, "cryptolocker.db")

# Clave privada del administrador, CIFRADA con AES-GCM (clave derivada de su
# contraseña con PBKDF2). Sin la contraseña del admin no se puede abrir.
RUTA_PRIV_ADMIN = os.path.join(CARPETA_DATOS, "admin_priv.enc")

# Clave pública del administrador. Es la "ancla de confianza": se guarda FUERA
# de la base de datos para que quien manipule la BD no pueda sustituirla.
RUTA_PUB_ADMIN = os.path.join(CARPETA_DATOS, "admin_pub.pem")

# CLAVE_LOG: 32 bytes aleatorios para el HMAC del historial de auditoría.
RUTA_CLAVE_LOG = os.path.join(CARPETA_DATOS, "clave_log.key")

# Datos asociados (AAD) con los que se cifra la privada del admin.
AAD_ADMIN = b"clave-privada-de-administrador"