import os
import pytest
from cryptography.exceptions import InvalidTag

from src.base.criptografia import (
    hashear, verificar_hash, cifrado_AES, descifrado_AES,
    proteger_con_contrasena, abrir_con_contrasena,
    generacion_claves, firmar, verificar_firma,
    cifrar_rsa, descifrar_rsa, calcular_hmac, TAM_CLAVE,
)


@pytest.fixture(scope="module")
def par_rsa():
    return generacion_claves()


@pytest.fixture(scope="module")
def otro_par_rsa():
    return generacion_claves()


# ---------- Hash de contraseña (PBKDF2) ----------
def test_hash_acepta_contrasena_correcta():
    assert verificar_hash("Hola123!", hashear("Hola123!")) is True


def test_hash_rechaza_contrasena_incorrecta():
    assert verificar_hash("otra", hashear("Hola123!")) is False


def test_misma_contrasena_da_hashes_distintos():
    # La sal aleatoria hace que el resultado cambie cada vez
    assert hashear("Hola123!") != hashear("Hola123!")


# ---------- AES-GCM ----------
def test_aes_ida_y_vuelta():
    clave = os.urandom(TAM_CLAVE)
    bloque = cifrado_AES(b"secreto", clave, b"aad")
    assert descifrado_AES(clave, bloque, b"aad") == b"secreto"


def test_aes_nonce_distinto_cada_vez():
    clave = os.urandom(TAM_CLAVE)
    assert cifrado_AES(b"x", clave, b"") != cifrado_AES(b"x", clave, b"")


def test_aes_detecta_ciphertext_modificado():
    clave = os.urandom(TAM_CLAVE)
    alterado = bytearray(cifrado_AES(b"secreto", clave, b"aad"))
    alterado[-1] ^= 1
    with pytest.raises(InvalidTag):
        descifrado_AES(clave, bytes(alterado), b"aad")


def test_aes_clave_incorrecta():
    bloque = cifrado_AES(b"secreto", os.urandom(TAM_CLAVE), b"aad")
    with pytest.raises(InvalidTag):
        descifrado_AES(os.urandom(TAM_CLAVE), bloque, b"aad")


def test_aes_aad_distinto():
    clave = os.urandom(TAM_CLAVE)
    bloque = cifrado_AES(b"secreto", clave, b"priv:ana")
    with pytest.raises(InvalidTag):
        descifrado_AES(clave, bloque, b"priv:luis")


# ---------- Proteger con contraseña (PBKDF2 + AES-GCM) ----------
def test_proteger_y_abrir_con_contrasena():
    bloque = proteger_con_contrasena(b"clave privada", "Hola123!", b"aad")
    assert abrir_con_contrasena(bloque, "Hola123!", b"aad") == b"clave privada"


def test_abrir_con_contrasena_incorrecta():
    bloque = proteger_con_contrasena(b"clave privada", "Hola123!", b"aad")
    with pytest.raises(InvalidTag):
        abrir_con_contrasena(bloque, "Mala123!", b"aad")


def test_abrir_bloque_manipulado():
    alterado = bytearray(proteger_con_contrasena(b"clave privada", "Hola123!", b"aad"))
    alterado[-1] ^= 1
    with pytest.raises(InvalidTag):
        abrir_con_contrasena(bytes(alterado), "Hola123!", b"aad")


# ---------- Firma RSA-PSS ----------
def test_firma_valida(par_rsa):
    priv, pub = par_rsa
    assert verificar_firma(pub, firmar(priv, b"datos"), b"datos") is True


def test_firma_alterada_se_rechaza(par_rsa):
    priv, pub = par_rsa
    firma = bytearray(firmar(priv, b"datos"))
    firma[0] ^= 1
    assert verificar_firma(pub, bytes(firma), b"datos") is False


def test_datos_modificados_se_rechazan(par_rsa):
    priv, pub = par_rsa
    firma = firmar(priv, b"datos")
    assert verificar_firma(pub, firma, b"datos modificados") is False


def test_firma_de_otra_clave_se_rechaza(par_rsa, otro_par_rsa):
    firma = firmar(otro_par_rsa[0], b"datos")
    assert verificar_firma(par_rsa[1], firma, b"datos") is False


# ---------- RSA-OAEP ----------
def test_oaep_ida_y_vuelta(par_rsa):
    priv, pub = par_rsa
    assert descifrar_rsa(priv, cifrar_rsa(pub, b"12345678")) == b"12345678"


def test_oaep_con_otra_privada_falla(par_rsa, otro_par_rsa):
    cifrado = cifrar_rsa(par_rsa[1], b"12345678")
    with pytest.raises(ValueError):
        descifrar_rsa(otro_par_rsa[0], cifrado)


def test_oaep_cifrado_modificado_falla(par_rsa):
    priv, pub = par_rsa
    alterado = bytearray(cifrar_rsa(pub, b"12345678"))
    alterado[0] ^= 1
    with pytest.raises(ValueError):
        descifrar_rsa(priv, bytes(alterado))


# ---------- HMAC ----------
def test_hmac_es_determinista_y_depende_de_la_clave():
    k1, k2 = os.urandom(32), os.urandom(32)
    assert calcular_hmac(k1, b"evento") == calcular_hmac(k1, b"evento")
    assert calcular_hmac(k1, b"evento") != calcular_hmac(k2, b"evento")
    assert calcular_hmac(k1, b"evento") != calcular_hmac(k1, b"evento2")