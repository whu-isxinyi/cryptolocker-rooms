# Modulo de primitivas criptograficas: PBKDF2, AES-GCM, RSA, sales y nonces.
import os
import hmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERACIONES = 600000
TAM_CLAVE = 32 # clave AES-256 tiene 256 bits: 256/8=32 bytes
TAM_SAL = 16 #bytes

 
def derivar_clave(password: str, sal: bytes) -> bytes:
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
    return kdf.derive(password.encode("utf-8")) # convertimos el texto de la contraseña a bytes UTF-8

def hashear_password(password: str) -> bytes:
    # 1. generar una sal aleatoria
    sal = os.urandom(TAM_SAL)
    # 2. derivar el hash con esa sal
    hash_ = derivar_clave(password, sal)
    # 3. guardamos sal + hash juntos en un solo bloque de bytes
    return sal + hash_

def verificar_password(password: str, almacenado: bytes) -> bool:
    # 1. separar la sal (los primeros TAM_SAL bytes) y el hash (el resto)
    sal = almacenado[:TAM_SAL]
    hash_esperado = almacenado[TAM_SAL:]
    # 2. recalcular el hash con la contraseña que nos dan
    hash_calculado = derivar_clave(password, sal)
    # 3. comparar en tiempo constante
    return hmac.compare_digest(hash_calculado, hash_esperado)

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
    h1 = hashear_password("Hola123!")
    h2 = hashear_password("Hola123!")
    print(len(h1))
    print(h1 == h2)
    print(verificar_password("Hola123!", h1))
    print(verificar_password("otra", h1))