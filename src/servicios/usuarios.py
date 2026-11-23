"""Lógica de usuarios: política de contraseñas, registro y autenticación.

El archivo está dividido en dos capas:

  - LÓGICA (crear_cuenta, autenticar): NO usa input() ni print().
    Recibe parámetros, hace el trabajo y, si algo falla, lanza una excepción.
    La pueden reutilizar la consola, la web y los tests.

  - CONSOLA (registrar, iniciar_sesion): pide datos con input()/getpass()
    y muestra mensajes con print(). Solo llama a la capa de lógica.

¿Por qué separarlo? Una página web no puede usar input(), y los tests
automáticos tampoco. Si la lógica estuviera mezclada con input/print,
habría que reescribirla para cada interfaz.
"""
import re
from getpass import getpass

from cryptography.exceptions import InvalidTag
from src.servicios.auditoria import registrar_evento
from src.base.criptografia import (hashear, verificar_hash, generacion_claves,
                                   priv_a_bytes, pub_a_bytes, cargar_priv,
                                   proteger_con_contrasena, abrir_con_contrasena)
from src.base.base_datos import crear_usuario, obtener_usuario, actualizar_intentos

# SIN CAMBIOS: nº de contraseñas erróneas seguidas tras las que se bloquea la cuenta.
MAX_INTENTOS = 5



# Código de Silvia: el AAD era la MISMA frase para todos los usuarios.
'''
AAD_PRIV = b"clave-privada-de-usuario"   # "Ata el cifrado a 'clave privada de usuario'"
'''
# NUEVO: el AAD ahora depende del usuario (ver función _aad_priv más abajo).
# Motivo: con el AAD igual para todos, un atacante con acceso a la BD podría
# copiar el bloque cifrado de Ana a la fila de Bob y AES-GCM no se quejaría.
# Con "priv:ana" y "priv:bob", cada bloque solo se abre en su propia cuenta.


# NUEVO: hash de relleno para el login de usuarios que NO existen.
# Si el usuario no existe, la versión antigua respondía al instante; si existía,
# tardaba (PBKDF2 es lento a propósito). Midiendo el tiempo, un atacante podría
# descubrir qué usuarios existen. Calculando un PBKDF2 "de mentira" en ambos
# casos, el tiempo de respuesta es parecido y no se filtra esa información.
HASH_FALSO = hashear("relleno-no-es-una-contraseña-real")


# NUEVO: excepciones propias.
# No son "clases con lógica": solo son tipos de error con nombre. Sirven
# para que una función AVISE de qué ha ido mal sin imprimir nada, y que
# quien la llame (consola, web, test) decida qué hacer con el aviso.
class CredencialesIncorrectas(Exception):
    """Usuario inexistente, contraseña mala o bloque cifrado manipulado.
    Se usa UN solo tipo para los tres casos a propósito: así no revelamos
    cuál de ellos ha ocurrido."""


class CuentaBloqueada(Exception):
    """La cuenta superó MAX_INTENTOS fallos seguidos."""


class DatosInvalidos(Exception):
    """Usuario o contraseña no cumplen la política, o el usuario ya existe.
    El texto de la excepción explica el motivo y es seguro mostrarlo."""



# VALIDACIONES


# Código de Silvia: solo se rechazaba el nombre vacío y el carácter '|'.
# (estaba dentro de registrar())

'''
    if not usuario:
        print("El nombre de usuario no puede estar vacío")
        return
    if "|" in usuario: #Es el separador de la firma
        print("Nombre de usuario no válido")
        return
'''
# NUEVO: función aparte y más estricta. Solo permite letras, números y "_",
# de 3 a 32 caracteres. Al no permitir '|' (ni nada raro) el formato
# "usuario|clave_pública" que firma el admin nunca puede ser ambiguo.
# Es una "lista blanca": en vez de prohibir lo malo, solo permitimos lo bueno.
def usuario_valido(usuario: str) -> bool:
    # fullmatch exige que TODO el texto cumpla el patrón (no solo una parte)
    return re.fullmatch(r"[A-Za-z0-9_]{3,32}", usuario) is not None


def contrasena_robusta(contrasena: str) -> str:
    """Devuelve 'Correcta' o el motivo concreto por el que no es válida.
    SIN CAMBIOS respecto a mi amiga, salvo el límite máximo (marcado abajo)."""
    if len(contrasena) < 8:
        return "Mínimo 8 caracteres"
    # NUEVO: máximo 128. Sin límite, alguien podría enviar una contraseña de
    # millones de caracteres y hacer que el servidor se quede calculando.
    if len(contrasena) > 128:
        return "Máximo 128 caracteres"
    if not re.search(r"[a-z]", contrasena):
        return "Falta una minúscula"
    if not re.search(r"[A-Z]", contrasena):
        return "Falta una mayúscula"
    if not re.search(r"\d", contrasena):
        return "Falta un número"
    if not re.search(r"[^\w\s]", contrasena):
        return "Falta un símbolo"
    return "Correcta"


def _aad_priv(usuario: str) -> bytes:
    """NUEVO. Devuelve los 'datos asociados' (AAD) de AES-GCM para la privada
    de ESTE usuario, p. ej. b"priv:ana".

    El AAD no se cifra, pero queda atado al tag de autenticación: si al
    descifrar se da un AAD distinto, AES-GCM lanza InvalidTag. Así el bloque
    cifrado de Ana no sirve en la cuenta de Bob."""
    return b"priv:" + usuario.encode("utf-8")


# Código de Silvia: registrar() hacía TODO junto: pedir datos, validar,
# generar claves, cifrar, guardar e imprimir.

'''
def registrar():
    usuario = input("Nombre de usuario:\n").strip()

    if not usuario:
        print("El nombre de usuario no puede estar vacío")
        return
    if "|" in usuario: #Es el separador de la firma
        print("Nombre de usuario no válido")
        return

    contrasena = getpass("Contraseña: ") #ocultar contraseña

    fallo = contrasena_robusta(contrasena)

    if fallo != "Correcta":
        print(f"Contraseña no robusta: {fallo}")
        return

    if getpass("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return

    hash_contrasena=hashear(contrasena)
    clave_priv, clave_public=generacion_claves()
    #Pasamos a bytes las claves ya que AES y firma trabajan con bytes
    clave_priv_bytes=priv_a_bytes(clave_priv)
    clave_public_bytes=pub_a_bytes(clave_public)

    # firma = NULL y estado = 'pendiente' (...) el admin firma después desde la consola
    if crear_usuario(usuario, hash_contrasena, proteger_con_contrasena(clave_priv_bytes, contrasena, AAD_PRIV), clave_public_bytes):
        print("Registro correcto, pendiente de aprobación del administrador")
    else:
        print("No se pudo completar el registro")
'''


# NUEVO: LÓGICA DEL REGISTRO (sin input ni print).
# Es la MISMA secuencia de pasos que hacía mi amiga, solo que ahora
# recibe los datos por parámetro y avisa de los errores con excepciones.
def crear_cuenta(usuario: str, contrasena: str, rol: str = "CLIENTE") -> None:
    """Registra un usuario nuevo.
    No devuelve nada si todo va bien. Lanza DatosInvalidos si el usuario o la
    contraseña no cumplen la política, o si el usuario ya existe."""

    # Validamos AQUÍ también aunque la consola ya lo haya hecho: la lógica nunca
    # debe fiarse de que quien la llama (consola, web...) validó antes.
    if not usuario_valido(usuario):
        raise DatosInvalidos("Usuario no válido (3-32 caracteres: letras, números o _)")
    fallo = contrasena_robusta(contrasena)
    if fallo != "Correcta":
        raise DatosInvalidos(f"Contraseña no robusta: {fallo}")

    # PASO 1 (igual que antes): hash de la contraseña para comprobarla en el login.
    # Internamente: sal_A aleatoria + PBKDF2-HMAC-SHA256. Devuelve sal + hash.
    hash_contrasena = hashear(contrasena)

    # PASO 2 (igual): par de claves RSA-3072 del usuario.
    clave_priv, clave_pub = generacion_claves()

    # PASO 3 (igual): pasamos las claves a bytes (formato PEM), porque tanto
    # AES como la base de datos trabajan con bytes, no con objetos de Python.
    priv_bytes = priv_a_bytes(clave_priv)
    pub_bytes = pub_a_bytes(clave_pub)

    # PASO 4: ciframos la privada con AES-GCM. La función proteger_con_contrasena
    # genera una sal NUEVA (sal_B, distinta de la del hash), deriva la clave AES
    # de la contraseña con PBKDF2 y cifra con un nonce aleatorio.
    # CAMBIO: el AAD ahora es b"priv:<usuario>" en vez de una frase fija.
    priv_cifrada = proteger_con_contrasena(priv_bytes, contrasena, _aad_priv(usuario))

    # PASO 5: guardamos en la BD. La firma queda en NULL = "pendiente de que el
    # admin firme". Si el usuario ya existía, crear_usuario devuelve False.
    if not crear_usuario(usuario, hash_contrasena, priv_cifrada, pub_bytes, rol):
        raise DatosInvalidos("Ese usuario ya existe")

    # (Tarea 6, auditoría: aquí se anotará el evento "REGISTRO")


# Código de Silvia: iniciar_sesion() mezclaba input, comprobaciones y print.

'''
def iniciar_sesion():
    usuario = input("Nombre de usuario:\n").strip()
    contrasena = getpass("Contraseña: ")

    fila = obtener_usuario(usuario)

    if fila is None:
        print("Credenciales incorrectas")
        return None

    hash_, intentos, clave_priv, clave_public, rol = fila

    #Comprueba si la cuenta está bloqueada
    if intentos >= MAX_INTENTOS:
        print("Cuenta bloqueada por demasiados intentos fallidos")
        return None

    #Comprueba la contraseña
    if not verificar_hash(contrasena, hash_):
        #Si la contraseña es incorrecta suma un intento
        actualizar_intentos(usuario, intentos + 1)
        print("Credenciales incorrectas")
        return None

    try:
        priv_bytes = abrir_con_contrasena(clave_priv, contrasena, AAD_PRIV)
    except InvalidTag:
        print("Clave privada corrupta o manipulada")
        return None

    actualizar_intentos(usuario, 0)
    print("Login correcto")
    return usuario, rol, cargar_priv(priv_bytes)
'''


# NUEVO: LÓGICA DEL LOGIN (sin input ni print).
# El ORDEN de las comprobaciones es el mismo que el de mi amiga (estaba bien):
#   existe -> bloqueada -> contraseña -> abrir privada -> reset de intentos
def autenticar(usuario: str, contrasena: str):
    """Comprueba las credenciales.
    Si son correctas devuelve (usuario, rol, clave_privada), donde la clave
    privada es un OBJETO que debe vivir SOLO en memoria (nunca en disco).
    Si no, lanza CredencialesIncorrectas o CuentaBloqueada."""

    fila = obtener_usuario(usuario)

    # CASO 1: el usuario no existe.
    # ANTES: se imprimía y se devolvía al instante.
    # AHORA: gastamos el mismo tiempo que si existiera (hash falso) y lanzamos
    # el MISMO error que para una contraseña mala, para no revelar si existe.
    if fila is None:
        verificar_hash(contrasena, HASH_FALSO)
        raise CredencialesIncorrectas()

    # Desempaquetamos las 5 columnas que devuelve obtener_usuario, EN ESE ORDEN.
    # (_pub: la clave pública no se necesita aquí; el guion bajo indica "no la uso")
    hash_, intentos, priv_cifrada, _pub, rol = fila

    # CASO 2: cuenta bloqueada. Se rechaza SIN comprobar la contraseña.
    if intentos >= MAX_INTENTOS:
        raise CuentaBloqueada()

    # CASO 3: contraseña incorrecta. Se suma un intento y se rechaza.
    # verificar_hash compara en tiempo constante (hmac.compare_digest).
    if not verificar_hash(contrasena, hash_):
        actualizar_intentos(usuario, intentos + 1)
        raise CredencialesIncorrectas()

    # PASO 4: abrir la privada con AES-GCM.
    # Si falla InvalidTag, la contraseña era buena pero el dato de la BD fue
    # manipulado (o el AAD no coincide). Se rechaza: NUNCA se continúa como si
    # los datos fueran válidos (lo exige el enunciado).
    try:
        priv_bytes = abrir_con_contrasena(priv_cifrada, contrasena, _aad_priv(usuario))
    except InvalidTag:
        raise CredencialesIncorrectas()

    # PASO 5: todo correcto. Contador de fallos a 0 y devolvemos la privada.
    actualizar_intentos(usuario, 0)
    # (Tarea 6, auditoría: aquí se anotará el evento "LOGIN")
    return usuario, rol, cargar_priv(priv_bytes)



# NUEVO: CAPA DE CONSOLA.
# Hacen lo mismo que las funciones antiguas desde el punto de vista del
# usuario (mismos textos), pero ahora SOLO piden datos y muestran mensajes;
# el trabajo real lo hacen crear_cuenta() y autenticar().
def registrar():
    """Registro interactivo por consola."""
    usuario = input("Nombre de usuario:\n").strip()   # strip quita espacios sobrantes
    contrasena = getpass("Contraseña: ")              # getpass NO muestra lo que se escribe
    if getpass("Repite la contraseña: ") != contrasena:
        print("Las contraseñas no coinciden")
        return
    try:
        crear_cuenta(usuario, contrasena)
        print("Registro correcto, pendiente de aprobación del administrador")
    except DatosInvalidos as e:
        # El texto de la excepción ya explica el motivo ("Falta un número"...)
        print(e)


def iniciar_sesion():
    """Login interactivo. Devuelve (usuario, rol, clave_privada) o None."""
    usuario = input("Nombre de usuario:\n").strip()
    contrasena = getpass("Contraseña: ")
    try:
        sesion = autenticar(usuario, contrasena)
        print("Login correcto")
        return sesion
    except CuentaBloqueada:
        print("Cuenta bloqueada por demasiados intentos fallidos")
    except CredencialesIncorrectas:
        # Mismo mensaje para usuario inexistente, contraseña mala o BD manipulada
        print("Credenciales incorrectas")
    return None