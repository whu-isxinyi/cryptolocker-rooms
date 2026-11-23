# Modulo de primitivas criptograficas: PBKDF2, AES-GCM, RSA, sales y nonces.
import os
import hmac
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import hashlib


ITERACIONES = 600000
TAM_CLAVE = 32 # clave AES-256 tiene 256 bits: 256/8=32 bytes
TAM_SAL = 16 #bytes
TAM_NONCE= 12
RSA_BITS = 3072
 
#HASH
def derivar_clave(contrasena: str, sal: bytes) -> bytes:
    """
    derivar_clave convierte una contraseña en una clave de 32 bytes usando una sal.
    La usaremos para comprobar el login y proteger la clave privada con AES-GCM.
    Si le das la misma contraseña y la misma sal, sale siempre la misma clave
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=TAM_CLAVE,
        salt=sal,
        iterations=ITERACIONES,
    )
    return kdf.derive(contrasena.encode("utf-8")) # convertimos el texto de la contraseña a bytes UTF-8

def hashear(mensaje: str) -> bytes:
    # 1. generar una sal aleatoria
    sal = os.urandom(TAM_SAL)
    # 2. derivar el hash con esa sal
    hash_ = derivar_clave(mensaje, sal)
    return sal + hash_ # guardamos sal y el hash juntos en un solo bloque de bytes, para no poner dos columnas

def verificar_hash(mensaje: str, almacenado: bytes) -> bool:
    # 1. separar la sal (los primeros TAM_SAL bytes) y el hash (el resto)
    sal = almacenado[:TAM_SAL]
    hash_esperado = almacenado[TAM_SAL:]
    # 2. recalcular el hash con la contraseña que nos dan
    hash_calculado = derivar_clave(mensaje, sal)
    # 3. comparar en tiempo constante
    return hmac.compare_digest(hash_calculado, hash_esperado) 


#AES

def cifrado_AES(mensaje: bytes, clave: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(TAM_NONCE)
    aesgcm = AESGCM(clave)
    return nonce + aesgcm.encrypt(nonce, mensaje, aad) # guardamos nonce y el cifrado juntos en un solo bloque de bytes, para no poner dos columnas


def descifrado_AES(clave: bytes, almacenado: bytes, aad: bytes) -> bytes:
    nonce = almacenado[:TAM_NONCE]
    texto_cifrado=almacenado[TAM_NONCE:]
    aesgcm = AESGCM(clave)
    return aesgcm.decrypt(nonce, texto_cifrado, aad)

def proteger_con_contrasena(dato: bytes, contrasena: str, aad: bytes) -> bytes:
    """Sal B -> clave AES desde la contraseña -> cifra.
    Devuelve sal + nonce + cifrado + tag. La clave AES no se guarda."""
    bloque = hashear(contrasena)          # sal(16) + hash(32)
    sal, clave = bloque[:TAM_SAL], bloque[TAM_SAL:]
    return sal + cifrado_AES(dato, clave, aad)

def abrir_con_contrasena(bloque: bytes, contrasena: str, aad: bytes) -> bytes:
    """Inversa de proteger_con_contrasena. Lanza InvalidTag si falla."""
    sal, resto = bloque[:TAM_SAL], bloque[TAM_SAL:]
    clave = derivar_clave(contrasena, sal)
    return descifrado_AES(clave, resto, aad)



# RSA

def generacion_claves():
    clave_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072) 
    clave_public = clave_priv.public_key() 
    return clave_priv, clave_public


def priv_a_bytes(priv) -> bytes:
    """PEM sin cifrar: SOLO para cifrarlo enseguida con AES-GCM."""
    return priv.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())


def pub_a_bytes(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def cargar_priv(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)


def cargar_pub(pem: bytes):
    return serialization.load_pem_public_key(pem)



# RSA-PSS: firma digital
def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def firmar(priv, datos: bytes) -> bytes:
    return priv.sign(datos, _pss(), hashes.SHA256())


def verificar_firma(pub, firma: bytes, datos: bytes) -> bool:
    """True si es válida; False si está alterada o es inválida (no lanza)."""
    try:
        pub.verify(firma, datos, _pss(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False

def datos_a_firmar(usuario: str, pub_bytes: bytes) -> bytes:
    """Definimos lo firmado. '|' separa los campos de usuario y clave publica."""  
    return usuario.encode("utf-8") + b"|" + pub_bytes 


# RSA-OAEP: cifrado asimétrico (para el código de la taquilla)
def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def cifrar_rsa(pub, datos: bytes) -> bytes:
    return pub.encrypt(datos, _oaep())


def descifrar_rsa(priv, cifrado: bytes) -> bytes:
    """Lanza ValueError si el cifrado fue alterado o la clave no corresponde."""
    return priv.decrypt(cifrado, _oaep())

# HMAC-SHA256: etiqueta de autenticación (se usa en el historial de auditoría)
def calcular_hmac(clave: bytes, datos: bytes) -> bytes:
    """Devuelve el HMAC-SHA256 (32 bytes) de 'datos' con 'clave'.
    Sin la clave es imposible fabricar una etiqueta válida."""
    return hmac.new(clave, datos, hashlib.sha256).digest()


# para comprobar que funcionan las funciones, luego se borran
if __name__ == "__main__":
    # comprobar derivar_clave
    import os
    sal = os.urandom(TAM_SAL)
    k1 = derivar_clave("hola", sal)
    k2 = derivar_clave("hola", sal)
    k3 = derivar_clave("hola", os.urandom(TAM_SAL))
    print(k1 == k2, k1 == k3, len(k1))

    # hashear y verificar
    h1 = hashear("Hola123!")
    h2 = hashear("Hola123!")
    print(len(h1))
    print(h1 == h2)
    print(verificar_hash("Hola123!", h1))
    print(verificar_hash("otra", h1))