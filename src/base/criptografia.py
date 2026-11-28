"""
Primitivas criptográficas: PBKDF2, AES-GCM, RSA-OAEP, RSA-PSS y HMAC.
"""
import os
import hmac
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


ITERACIONES = 600000   # Coste computacional alto frente a fuerza bruta offline
TAM_CLAVE = 32         # 256 bits para AES-256 y HMAC-SHA256
TAM_SAL = 16           # 128 bits de sal aleatoria por derivación
TAM_NONCE = 12         # 96 bits: tamaño estándar óptimo para evitar colisiones en GCM
RSA_BITS = 3072        # Equivalente a ~128 bits de seguridad simétrica


# PBKDF2

def derivar_clave(contrasena: str, sal: bytes) -> bytes:
    """Deriva una clave de 32 bytes con PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=TAM_CLAVE,
        salt=sal,
        iterations=ITERACIONES,
    )
    return kdf.derive(contrasena.encode("utf-8"))


def hashear(mensaje: str) -> bytes:
    """Genera sal aleatoria y devuelve sal (16 B) + hash PBKDF2 (32 B)."""
    sal = os.urandom(TAM_SAL)
    hash_ = derivar_clave(mensaje, sal)
    return sal + hash_


def verificar_hash(mensaje: str, almacenado: bytes) -> bool:
    """Verifica un texto contra un bloque sal + hash guardado."""
    sal = almacenado[:TAM_SAL]
    hash_esperado = almacenado[TAM_SAL:]
    hash_calculado = derivar_clave(mensaje, sal)
    return hmac.compare_digest(hash_calculado, hash_esperado)


# AES-GCM

def cifrado_AES(mensaje: bytes, clave: bytes, aad: bytes) -> bytes:
    """Cifra con AES-GCM y devuelve nonce (12 B) + texto cifrado con el tag."""
    nonce = os.urandom(TAM_NONCE)
    return nonce + AESGCM(clave).encrypt(nonce, mensaje, aad)


def descifrado_AES(clave: bytes, almacenado: bytes, aad: bytes) -> bytes:
    """Descifra con AES-GCM. Lanza InvalidTag si la clave, el AAD o los datos fallan."""
    nonce = almacenado[:TAM_NONCE]
    texto_cifrado = almacenado[TAM_NONCE:]
    return AESGCM(clave).decrypt(nonce, texto_cifrado, aad)


def proteger_con_contrasena(dato: bytes, contrasena: str, aad: bytes) -> bytes:
    """Cifra un dato derivando la clave AES desde la contraseña.
    Devuelve sal (16 B) + nonce (12 B) + cifrado + tag."""
    bloque = hashear(contrasena)
    sal, clave = bloque[:TAM_SAL], bloque[TAM_SAL:]
    return sal + cifrado_AES(dato, clave, aad)


def abrir_con_contrasena(bloque: bytes, contrasena: str, aad: bytes) -> bytes:
    """Descifra un bloque protegido con proteger_con_contrasena."""
    sal, resto = bloque[:TAM_SAL], bloque[TAM_SAL:]
    clave = derivar_clave(contrasena, sal)
    return descifrado_AES(clave, resto, aad)


# RSA: claves

def generacion_claves():
    """Genera un par de claves RSA de 3072 bits."""
    clave_priv = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    return clave_priv, clave_priv.public_key()


def priv_a_bytes(priv) -> bytes:
    """Serializa la clave privada a PEM (PKCS8)."""
    return priv.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())


def pub_a_bytes(pub) -> bytes:
    """Serializa la clave pública a PEM."""
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def cargar_priv(pem: bytes):
    """Carga una clave privada desde formato PEM."""
    return serialization.load_pem_private_key(pem, password=None)


def cargar_pub(pem: bytes):
    """Carga una clave pública desde formato PEM."""
    return serialization.load_pem_public_key(pem)


# RSA-PSS: firma digital

def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def firmar(priv, datos: bytes) -> bytes:
    """Firma los datos con la clave privada usando RSA-PSS."""
    return priv.sign(datos, _pss(), hashes.SHA256())


def verificar_firma(pub, firma: bytes, datos: bytes) -> bool:
    """Comprueba una firma RSA-PSS. Devuelve False si no es válida."""
    try:
        pub.verify(firma, datos, _pss(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def datos_a_firmar(usuario: str, pub_bytes: bytes) -> bytes:
    """Construye el bloque canónico (usuario|clave_publica) que firma el admin."""
    return usuario.encode("utf-8") + b"|" + pub_bytes


# RSA-OAEP: cifrado asimétrico

def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def cifrar_rsa(pub, datos: bytes) -> bytes:
    """Cifra con la clave pública usando RSA-OAEP."""
    return pub.encrypt(datos, _oaep())


def descifrar_rsa(priv, cifrado: bytes) -> bytes:
    """Descifra con la clave privada usando RSA-OAEP."""
    return priv.decrypt(cifrado, _oaep())


# HMAC-SHA256

def calcular_hmac(clave: bytes, datos: bytes) -> bytes:
    """Calcula el tag HMAC-SHA256 (32 bytes)."""
    return hmac.new(clave, datos, hashlib.sha256).digest()