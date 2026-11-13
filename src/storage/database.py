import os
import sqlite3

# Construimos la ruta "data/cryptolocker.db" de forma compatible con Windows, Mac y Linux.
# Se guarda en la carpeta data/ (que debe estar en el .gitignore) para no subir datos de prueba al repositorio.
DB = os.path.join("data", "cryptolocker.db")


def conectar():
    # Crea la carpeta "data" si todavía no existe; exist_ok=True evita que dé error si ya está creada.
    os.makedirs("data", exist_ok=True)
    
    # Abre la conexión con el archivo de la base de datos (si el archivo no existe, SQLite lo crea vacío automáticamente).
    conexion = sqlite3.connect(DB)
    
    # Ejecuta una sentencia SQL para crear la tabla "usuarios" solo si no existe todavía:
    # - id: identificador numérico único que se incrementa solo (1, 2, 3...).
    # - usuario: texto único (UNIQUE) y obligatorio (NOT NULL); impide registrar dos usuarios con el mismo nombre.
    # - hash_password: guarda el hash (y salt) de la contraseña en formato binario (BLOB), nunca en texto plano.
    # - intentos_fallidos: contador que empieza en 0 para bloquear o frenar ataques de fuerza bruta.
    # - creado_en: guarda automáticamente la fecha y hora exacta en la que se registró el usuario.
    conexion.execute("""CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario TEXT UNIQUE NOT NULL,
        hash_password BLOB NOT NULL,
        intentos_fallidos INTEGER NOT NULL DEFAULT 0,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP)""")
    
    # Devuelve el objeto de conexión listo para que otras funciones puedan leer o escribir en la base de datos.
    return conexion


def crear_usuario(usuario, hash_password) -> bool:
    # Abrimos la conexión con la base de datos
    conexion = conectar()
    try:
        # Insertamos el nuevo usuario. Usamos '?' (consultas parametrizadas) para evitar ataques de Inyección SQL (SQLi).
        conexion.execute("INSERT INTO usuarios (usuario, hash_password) VALUES (?, ?)",
                         (usuario, hash_password))
        # Confirmamos y guardamos los cambios de forma permanente en el archivo .db del disco.
        conexion.commit()
        return True
    except sqlite3.IntegrityError:
        # Si el nombre de usuario ya existe, SQLite lanza IntegrityError por la restricción UNIQUE de la tabla.
        # Capturamos el error para que el programa no se cierre y devolvemos False.
        return False
    finally:
        # El bloque 'finally' se ejecuta SIEMPRE (haya habido error o no), asegurando que cerramos la conexión
        # y liberamos el archivo de la base de datos.
        conexion.close()


def obtener_usuario(usuario):
    # Abrimos la conexión con la base de datos
    conexion = conectar()
    try:
        # Buscamos el hash de la contraseña y los intentos fallidos del usuario indicado.
        # .fetchone() devuelve una tupla (hash_password, intentos_fallidos) si lo encuentra, o None si el usuario no existe.
        return conexion.execute(
            "SELECT hash_password, intentos_fallidos FROM usuarios WHERE usuario = ?",
            (usuario,)).fetchone()
    finally:
        # Cerramos la conexión tras terminar la consulta de lectura.
        conexion.close()


def actualizar_intentos(usuario, intentos):
    # Abrimos la conexión con la base de datos
    conexion = conectar()
    try:
        # Actualizamos el contador de intentos fallidos (por ejemplo, sumando +1 si falla el login o poniendo 0 si acierta).
        conexion.execute("UPDATE usuarios SET intentos_fallidos = ? WHERE usuario = ?",
                         (intentos, usuario))
        # Guardamos el cambio en el disco.
        conexion.commit()
    finally:
        # Cerramos la conexión de forma segura.
        conexion.close()