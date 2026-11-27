"""
Acceso a la base de datos SQLite: se guarda y recupera datos. 
"""
import sqlite3
import os

from src.config import CARPETA_DATOS, RUTA_DB

# Las FECHAS se guardan como texto ISO en UTC (ej. 2026-11-27T10:00:00+00:00)
# Con ese formato fijo podemos comparar con < y > como si fueran texto


def conectar():
    """Abre la BD y crea las tablas si no existen."""
    os.makedirs(CARPETA_DATOS, exist_ok=True)
    conexion = sqlite3.connect(RUTA_DB)

    # Creamos las tablas
    # IF NOT EXISTS no modifica una tabla ya creada
    # Si se cambia una columna, hay que borrar data/ y volver a ejecutar crear_admin
    conexion.executescript(""" 
    CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario TEXT UNIQUE NOT NULL,          -- UNIQUE: no hay dos usuarios iguales
        hash_password BLOB NOT NULL,           -- sal (16 B) + hash PBKDF2 (32 B)
        clave_priv_cifrada BLOB NOT NULL,      -- privada RSA cifrada con AES-GCM
        clave_publica BLOB NOT NULL,           -- pública RSA en PEM
        firma_clave_publica BLOB,              -- NULL = pendiente de firma del admin
        rol TEXT NOT NULL DEFAULT 'CLIENTE',
        intentos_fallidos INTEGER NOT NULL DEFAULT 0,
        bloqueado_hasta TEXT,                  -- fecha ISO; NULL = no bloqueada
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS taquillas (
        numero INTEGER PRIMARY KEY
    );

    CREATE TABLE IF NOT EXISTS reservas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario TEXT NOT NULL,
        taquilla INTEGER NOT NULL,
        codigo_cifrado BLOB NOT NULL,          -- RSA-OAEP: solo el usuario lo lee
        hash_codigo BLOB NOT NULL,             -- sal + PBKDF2: la taquilla lo comprueba
        caduca_en TEXT NOT NULL,
        usado INTEGER NOT NULL DEFAULT 0,      -- 1 = código ya gastado (anti-replay)
        intentos INTEGER NOT NULL DEFAULT 0,   -- fallos al teclear el código
        activa INTEGER NOT NULL DEFAULT 1,     -- 0 = devuelta antes de caducar
        FOREIGN KEY (usuario) REFERENCES usuarios(usuario),
        FOREIGN KEY (taquilla) REFERENCES taquillas(numero)
    );

    CREATE TABLE IF NOT EXISTS auditoria (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fecha TEXT NOT NULL,
        evento TEXT NOT NULL,
        tag BLOB NOT NULL                      -- HMAC encadenado con el tag anterior
    );
    """)
    return conexion


#   USUARIOS
def crear_usuario(usuario, hash_password, clave_priv, clave_pub, rol="CLIENTE") -> bool:
    """Inserta un usuario nuevo, devuelve False si el nombre ya existe"""
    conexion = conectar()
    try:
        # No se inserta la firma: queda NULL hasta que el admin la haga
        conexion.execute(
            """INSERT INTO usuarios
               (usuario, hash_password, clave_priv_cifrada, clave_publica, rol)
               VALUES (?, ?, ?, ?, ?)""",
            (usuario, hash_password, clave_priv, clave_pub, rol))
        conexion.commit()
        return True
    except sqlite3.IntegrityError:
        # Salta por la restricción UNIQUE (usuario repetido)
        return False
    finally:
        conexion.close()  # se cierra siempre, aunque falle


def obtener_usuario(usuario):
    """Devuelve (hash_password, intentos, clave_priv_cifrada, clave_publica, rol) o None."""
    conexion = conectar()
    try:
        return conexion.execute(
            """SELECT hash_password, intentos_fallidos, clave_priv_cifrada,
                      clave_publica, rol
               FROM usuarios WHERE usuario = ?""",
            (usuario,)).fetchone()
    finally:
        conexion.close()


def actualizar_intentos(usuario, intentos):
    """Guarda el contador de intentos fallidos de login."""
    conexion = conectar()
    try:
        conexion.execute(
            "UPDATE usuarios SET intentos_fallidos = ? WHERE usuario = ?",
            (intentos, usuario))
        conexion.commit()
    finally:
        conexion.close()


def establecer_bloqueo(usuario, hasta):
    """Guarda hasta cuándo está bloqueada la cuenta (fecha ISO), o None para quitarlo."""
    conexion = conectar()
    try:
        conexion.execute(
            "UPDATE usuarios SET bloqueado_hasta = ? WHERE usuario = ?",
            (hasta, usuario))
        conexion.commit()
    finally:
        conexion.close()


def obtener_bloqueo(usuario):
    """Devuelve la fecha ISO hasta la que está bloqueada la cuenta, o None."""
    conexion = conectar()
    try:
        fila = conexion.execute(
            "SELECT bloqueado_hasta FROM usuarios WHERE usuario = ?",
            (usuario,)).fetchone()
        return fila[0] if fila else None
    finally:
        conexion.close()


def listar_pendientes():
    """Devuelve (usuario, clave_publica) de quienes aún no tienen firma del admin."""
    conexion = conectar()
    try:
        return conexion.execute(
            """SELECT usuario, clave_publica FROM usuarios
               WHERE firma_clave_publica IS NULL""").fetchall()
    finally:
        conexion.close()


def guardar_firma(usuario, firma: bytes):
    """Guarda la firma RSA-PSS que el admin ha hecho sobre la clave pública."""
    conexion = conectar()
    try:
        conexion.execute(
            "UPDATE usuarios SET firma_clave_publica = ? WHERE usuario = ?",
            (firma, usuario))
        conexion.commit()
    finally:
        conexion.close()


def obtener_pub_y_firma(usuario):
    """Devuelve (clave_publica, firma) o None si no existe. La firma es None si está pendiente."""
    conexion = conectar()
    try:
        return conexion.execute(
            "SELECT clave_publica, firma_clave_publica FROM usuarios WHERE usuario = ?",
            (usuario,)).fetchone()
    finally:
        conexion.close()


#   TAQUILLAS Y RESERVAS
def crear_taquilla(numero: int) -> bool:
    """Da de alta una taquilla. Devuelve False si ese número ya existe."""
    conexion = conectar()
    try:
        conexion.execute("INSERT INTO taquillas (numero) VALUES (?)", (numero,))
        conexion.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conexion.close()


def taquilla_libre(ahora: str):
    """Devuelve el número de la primera taquilla sin reserva vigente, o None."""
    conexion = conectar()
    try:
        # Libre = no aparece en ninguna reserva activa y no caducada
        fila = conexion.execute(
            """SELECT numero FROM taquillas
               WHERE numero NOT IN (
                   SELECT taquilla FROM reservas
                   WHERE activa = 1 AND caduca_en > ?
               )
               ORDER BY numero ASC
               LIMIT 1""",
            (ahora,),
        ).fetchone()
        return fila[0] if fila else None
    finally:
        conexion.close()


def crear_reserva(usuario, taquilla, codigo_cifrado, hash_codigo, caduca_en):
    """Guarda una reserva con el código cifrado (para el usuario) y su hash (para la taquilla)."""
    conexion = conectar()
    try:
        conexion.execute(
            """INSERT INTO reservas
               (usuario, taquilla, codigo_cifrado, hash_codigo, caduca_en)
               VALUES (?, ?, ?, ?, ?)""",
            (usuario, taquilla, codigo_cifrado, hash_codigo, caduca_en))
        conexion.commit()
    finally:
        conexion.close()


def reserva_de_taquilla(taquilla: int):
    """Última reserva de una taquilla: (id, hash_codigo, caduca_en, usado, intentos, activa) o None."""
    conexion = conectar()
    try:
        return conexion.execute(
            """SELECT id, hash_codigo, caduca_en, usado, intentos, activa
               FROM reservas WHERE taquilla = ? ORDER BY id DESC LIMIT 1""",
            (taquilla,)).fetchone()
    finally:
        conexion.close()


def reserva_activa(usuario, ahora: str):
    """Reserva vigente del usuario (activa y no caducada), aunque su código ya se haya usado.
    Devuelve (id, taquilla, codigo_cifrado, hash_codigo, caduca_en, usado, intentos) o None."""
    conexion = conectar()
    try:
        return conexion.execute(
            "SELECT id, taquilla, codigo_cifrado, hash_codigo, caduca_en, usado, intentos "
            "FROM reservas WHERE usuario = ? AND activa = 1 AND caduca_en > ?",
            (usuario, ahora),
        ).fetchone()
    finally:
        conexion.close()


def regenerar_codigo_bd(id_reserva, nuevo_codigo_cifrado, nuevo_hash_codigo):
    """Sustituye el código de una reserva y lo deja como nuevo (usado=0, intentos=0)."""
    conexion = conectar()
    try:
        conexion.execute(
            """UPDATE reservas
               SET codigo_cifrado = ?, hash_codigo = ?, usado = 0, intentos = 0
               WHERE id = ?""",
            (nuevo_codigo_cifrado, nuevo_hash_codigo, id_reserva))
        conexion.commit()
    finally:
        conexion.close()


def listar_reservas_activas(ahora: str):
    """Todas las reservas vigentes: (id, taquilla, hash_codigo, caduca_en, usado, intentos, activa).
    Hace falta recorrerlas porque cada hash lleva sal distinta y no se puede buscar por igualdad."""
    conexion = conectar()
    try:
        return conexion.execute(
            """SELECT id, taquilla, hash_codigo, caduca_en, usado, intentos, activa
               FROM reservas
               WHERE activa = 1 AND caduca_en > ?""",
            (ahora,),
        ).fetchall()
    finally:
        conexion.close()


def actualizar_reserva(id_reserva, usado=None, intentos=None, activa=None):
    """Actualiza solo los campos que se pasen; los demás se quedan como están."""
    campos, valores = [], []
    for nombre, valor in (("usado", usado), ("intentos", intentos), ("activa", activa)):
        if valor is not None:
            campos.append(f"{nombre} = ?")
            valores.append(valor)
    if not campos:
        return
    conexion = conectar()
    try:
        conexion.execute(
            f"UPDATE reservas SET {', '.join(campos)} WHERE id = ?",
            (*valores, id_reserva))
        conexion.commit()
    finally:
        conexion.close()


#   AUDITORÍA (el HMAC lo calcula servicios/auditoria.py)
def ultimo_tag():
    """Tag de la última línea del log, o None si está vacío."""
    conexion = conectar()
    try:
        fila = conexion.execute(
            "SELECT tag FROM auditoria ORDER BY id DESC LIMIT 1").fetchone()
        return fila[0] if fila else None
    finally:
        conexion.close()


def insertar_evento(fecha, evento, tag: bytes):
    """Añade una línea al log con su tag."""
    conexion = conectar()
    try:
        conexion.execute(
            "INSERT INTO auditoria (fecha, evento, tag) VALUES (?, ?, ?)",
            (fecha, evento, tag))
        conexion.commit()
    finally:
        conexion.close()


def leer_auditoria():
    """Todas las líneas (fecha, evento, tag) en orden, para verificar la cadena."""
    conexion = conectar()
    try:
        return conexion.execute(
            "SELECT fecha, evento, tag FROM auditoria ORDER BY id").fetchall()
    finally:
        conexion.close()