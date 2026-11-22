
import os
import sqlite3

# Ruta de la base de datos
DB = os.path.join("data", "cryptolocker.db")


def conectar():
    os.makedirs("data", exist_ok=True)

    conexion = sqlite3.connect(DB)

    conexion.execute("""CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario TEXT UNIQUE NOT NULL,
        hash_password BLOB NOT NULL,
        rol TEXT NOT NULL DEFAULT 'CLIENTE',
        intentos_fallidos INTEGER NOT NULL DEFAULT 0,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP)""")

    return conexion


def crear_usuario(usuario, hash_password, clave_priv, clave_pub, rol="CLIENTE") -> bool:
    conexion = conectar()
    try:
        conexion.execute(
            "INSERT INTO usuarios (usuario, hash_password, rol) VALUES (?, ?, ?)",
            (usuario, hash_password, rol)
        )
        conexion.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conexion.close()


def obtener_usuario(usuario):
    conexion = conectar()
    try:
        return conexion.execute(
            """SELECT hash_password, intentos_fallidos, rol
               FROM usuarios WHERE usuario = ?""",
            (usuario,)
        ).fetchone()
    finally:
        conexion.close()


def actualizar_intentos(usuario, intentos):
    conexion = conectar()
    try:
        conexion.execute(
            "UPDATE usuarios SET intentos_fallidos = ? WHERE usuario = ?",
            (intentos, usuario)
        )
        conexion.commit()
    finally:
        conexion.close()


if __name__ == "__main__":
    print(crear_usuario("prueba", b"hash", "CLIENTE"))
    print(crear_usuario("prueba", b"hash", "CLIENTE"))
    print(obtener_usuario("prueba"))
