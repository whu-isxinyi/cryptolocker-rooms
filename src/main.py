import re
import bcrypt



def registrar():
    usuario = input("Nombre de usuario:\n")
    contrasena = input("Contraseña:\n")
    fallo = contrasena_robusta(contrasena)
    if not fallo=="Correcta":
        print(f"Contraseña no robusta: {fallo}")
        return
    if input("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return
    if crear_usuario(usuario, hashear(contrasena)):
        print("Registro correcto")
    else:
        print("No se pudo completar el registro")

def iniciar_sesion():
    usuario = input("Nombre de usuario:\n")
    contrasena = input("Contraseña:\n")
    fila = obtener_usuario(usuario)
    if fila is None:
        print("Credenciales incorrectas")
        return None
    hash_, intentos = fila 
    if verificar(contrasena, hash_):
        print("Login correcto")
        #solicitar_locker(usuario) hay que generar token
        return usuario
    print("Credenciales incorrectas")
    return None

def contrasena_robusta(contrasena: str) -> str:
    #devuelve el fallo si hay fallo
    if len(contrasena) < 8:
        return "Mínimo 8 caracteres"
    if not re.search(r"[a-z]", contrasena):
        return "Falta una minúscula"
    if not re.search(r"[A-Z]", contrasena):
        return "Falta una mayúscula"
    if not re.search(r"\d", contrasena):
        return "Falta un número"
    if not re.search(r"[^\w\s]", contrasena):
        return "Falta un símbolo"
    return "Correcta"

def hashear(contrasena: str) -> bytes:
    #Genera sal aleatorio (gensalt) y devuelve el hash
    return bcrypt.hashpw(contrasena.encode("utf-8"), bcrypt.gensalt()) #Convertimos en bytes la contraseña

def verificar(contrasena: str, hash_guardado: bytes) -> bool:
    try:
        return bcrypt.checkpw(contrasena.encode("utf-8"), hash_guardado) #verificar contraseña
    except ValueError:
        return False

'''IA MIRARRR'''
'''import sqlite3

DB = "cryptolocker.db"


def conectar():
    con = sqlite3.connect(DB)
    con.execute("""CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        usuario TEXT UNIQUE NOT NULL,
        hash_password BLOB NOT NULL, 
        intentos_fallidos INTEGER NOT NULL DEFAULT 0,
        creado_en TEXT DEFAULT CURRENT_TIMESTAMP)""")
    return con


def crear_usuario(usuario, hash_password) -> bool:
    con = conectar()
    try:
        con.execute("INSERT INTO usuarios (usuario, hash_password) VALUES (?, ?)",
                    (usuario, hash_password))
        con.commit()
        return True
    except sqlite3.IntegrityError:      # usuario ya existente
        return False
    finally:
        con.close()


def obtener_usuario(usuario):
    """Devuelve (hash, intentos_fallidos) o None."""
    con = conectar()
    try:
        return con.execute("SELECT hash_password, intentos_fallidos "
                           "FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    finally:
        con.close()


def actualizar_intentos(usuario, intentos):
    con = conectar()
    try:
        con.execute("UPDATE usuarios SET intentos_fallidos = ? WHERE usuario = ?",
                    (intentos, usuario))
        con.commit()
    finally:
        con.close()
'''

while True:
    opcion = input("Hola, seleccione una opción para continuar:\n1) Registrarse\n2) Iniciar sesión\n3) Salir\nSelecció número: ")
    if opcion == "1":
        registrar()
    elif opcion == "2":
        usuario = iniciar_sesion()
        if usuario:
            print(f"Bienvenido, {usuario}")
    elif opcion == "3":
        break
    else:
        print("Opción no válida")