"""Acceso a la base de datos SQLite.

Esta capa SOLO guarda y recupera datos. No cifra, no firma ni verifica nada:
eso lo hacen criptografia.py y los servicios. Mantenerlo separado es la
"separación entre lógica de aplicación y operaciones criptográficas" del enunciado.
"""
import sqlite3
import os

from src.config import CARPETA_DATOS, RUTA_DB


def conectar():
    """Abre la conexión a la BD y crea las tablas si todavía no existen."""
    os.makedirs(CARPETA_DATOS, exist_ok=True)
    conexion = sqlite3.connect(RUTA_DB)

    conexion.executescript("""
    CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario TEXT UNIQUE NOT NULL,
        hash_password BLOB NOT NULL,
        clave_priv_cifrada BLOB NOT NULL,
        clave_publica BLOB NOT NULL,
        firma_clave_publica BLOB,
        rol TEXT NOT NULL DEFAULT 'CLIENTE',
        intentos_fallidos INTEGER NOT NULL DEFAULT 0,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS taquillas (
        numero INTEGER PRIMARY KEY
    );

    CREATE TABLE IF NOT EXISTS reservas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario TEXT NOT NULL,
        taquilla INTEGER NOT NULL,
        codigo_cifrado BLOB NOT NULL,
        hash_codigo BLOB NOT NULL,
        caduca_en TEXT NOT NULL,
        usado INTEGER NOT NULL DEFAULT 0,
        intentos INTEGER NOT NULL DEFAULT 0,
        activa INTEGER NOT NULL DEFAULT 1,
        FOREIGN KEY (usuario) REFERENCES usuarios(usuario),
        FOREIGN KEY (taquilla) REFERENCES taquillas(numero)
    );

    CREATE TABLE IF NOT EXISTS auditoria (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fecha TEXT NOT NULL,
        evento TEXT NOT NULL,
        tag BLOB NOT NULL
    );
    """)
    return conexion


# USUARIOS
def crear_usuario(usuario, hash_password, clave_priv, clave_pub, rol="CLIENTE") -> bool:
    """Inserta un usuario nuevo. Devuelve False si el nombre ya existe.

    clave_priv: bloque ya CIFRADO (nunca la privada en claro).
    La firma queda a NULL: el admin la añadirá después.
    """
    conexion = conectar()
    try:
        conexion.execute(
            """INSERT INTO usuarios
               (usuario, hash_password, clave_priv_cifrada, clave_publica, rol)
               VALUES (?, ?, ?, ?, ?)""",
            (usuario, hash_password, clave_priv, clave_pub, rol))
        conexion.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conexion.close()


def obtener_usuario(usuario):
    """Devuelve (hash_password, intentos, clave_priv_cifrada, clave_publica, rol)
    o None si el usuario no existe. El ORDEN importa: usuarios.py lo desempaqueta así.
    """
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


def listar_pendientes():
    """Usuarios cuya clave pública aún no ha firmado el admin.
    Devuelve una lista de (usuario, clave_publica). Lo usa firmar_clave.py.
    """
    conexion = conectar()
    try:
        return conexion.execute(
            """SELECT usuario, clave_publica FROM usuarios
               WHERE firma_clave_publica IS NULL""").fetchall()
    finally:
        conexion.close()


def guardar_firma(usuario, firma: bytes):
    """Guarda la firma que el admin ha hecho sobre la clave pública del usuario."""
    conexion = conectar()
    try:
        conexion.execute(
            "UPDATE usuarios SET firma_clave_publica = ? WHERE usuario = ?",
            (firma, usuario))
        conexion.commit()
    finally:
        conexion.close()


def obtener_pub_y_firma(usuario):
    """Devuelve (clave_publica, firma) o None si el usuario no existe.
    La firma será None si el usuario sigue pendiente. Lo usa firmas.py.
    """
    conexion = conectar()
    try:
        return conexion.execute(
            "SELECT clave_publica, firma_clave_publica FROM usuarios WHERE usuario = ?",
            (usuario,)).fetchone()
    finally:
        conexion.close()


# TAQUILLAS Y RESERVAS
def crear_taquilla(numero: int) -> bool:
    """Da de alta una taquilla. False si ya existía."""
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
    """Devuelve el número de la primera taquilla libre registrada en la BD o None."""
    conexion = conectar()
    try:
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
    """Guarda una reserva nueva con el código cifrado y su hash."""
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


"""def reserva_activa(usuario, ahora: str):"""
"""Reserva vigente de un usuario:
(id, taquilla, codigo_cifrado, hash_codigo, caduca_en, usado, intentos) o None.
"""
"""conexion = conectar()
try:
    return conexion.execute("""
"""SELECT id, taquilla, codigo_cifrado, hash_codigo, caduca_en, usado, intentos
    FROM reservas
    WHERE usuario = ? AND activa = 1 AND usado = 0 AND caduca_en > ?
    ORDER BY id DESC LIMIT 1""", """(usuario, ahora)).fetchone()
finally:
conexion.close()"""


def reserva_de_taquilla(taquilla: int):
    """Reserva más reciente de una taquilla:
    (id, hash_codigo, caduca_en, usado, intentos, activa) o None.
    """
    conexion = conectar()
    try:
        return conexion.execute(
            """SELECT id, hash_codigo, caduca_en, usado, intentos, activa
               FROM reservas WHERE taquilla = ? ORDER BY id DESC LIMIT 1""",
            (taquilla,)).fetchone()
    finally:
        conexion.close()

def reserva_activa(usuario, ahora: str):
    """Reserva vigente de un usuario (activa y no caducada, aunque el código actual ya se haya usado):
    (id, taquilla, codigo_cifrado, hash_codigo, caduca_en, usado, intentos) o None."""
    conexion = conectar()
    try:
        return conexion.execute(
            "SELECT id, taquilla, codigo_cifrado, hash_codigo, caduca_en, usado, intentos "
            "FROM reservas WHERE usuario = ? AND activa = 1 AND caduca_en > ?",
            (usuario, ahora),
        ).fetchone()
    finally:
        conexion.close()

#NUEVAS

def reserva_por_hash(hash_codigo: bytes):
    """Busca una reserva por el hash de su código:
    (id, taquilla, caduca_en, usado, intentos, activa) o None."""
    conexion = conectar()
    try:
        return conexion.execute(
            """SELECT id, taquilla, caduca_en, usado, intentos, activa
               FROM reservas WHERE hash_codigo = ? ORDER BY id DESC LIMIT 1""",
            (hash_codigo,),
        ).fetchone()
    finally:
        conexion.close()

def regenerar_codigo_bd(id_reserva, nuevo_codigo_cifrado, nuevo_hash_codigo):
    """Guarda un nuevo código cifrado, su hash y reactiva el uso (usado=0, intentos=0)."""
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
    """Devuelve todas las reservas activas y no caducadas:
    lista de (id, taquilla, hash_codigo, caduca_en, usado, intentos, activa)."""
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
    """Actualiza solo los campos que se pasen (los que no, se dejan como están)."""
    campos, valores = [], []
    for nombre, valor in (("usado", usado), ("intentos", intentos), ("activa", activa)):
        if valor is not None:
            # Los NOMBRES de columna son fijos (escritos por nosotros);
            # los VALORES siempre van con "?".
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


# AUDITORÍA (el HMAC lo calcula servicios/auditoria.py, no esta capa)
def ultimo_tag():
    """Tag de la última línea del log, o None si el log está vacío."""
    conexion = conectar()
    try:
        fila = conexion.execute(
            "SELECT tag FROM auditoria ORDER BY id DESC LIMIT 1").fetchone()
        return fila[0] if fila else None
    finally:
        conexion.close()


def insertar_evento(fecha, evento, tag: bytes):
    """Añade una línea al log."""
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