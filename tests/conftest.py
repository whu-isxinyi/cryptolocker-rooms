"""
Fixtures comunes para la suite de pruebas (entorno aislado en carpeta temporal).
"""
import os
import pytest

from src.base import base_datos, criptografia
from src.base.criptografia import (generacion_claves, pub_a_bytes, firmar,
                                   datos_a_firmar)
from src.servicios import auditoria, firmas, usuarios


@pytest.fixture(scope="session")
def par_usuarios():
    return generacion_claves()


@pytest.fixture(scope="session")
def par_admin():
    return generacion_claves()


@pytest.fixture(autouse=True)
def entorno(tmp_path, monkeypatch, par_usuarios, par_admin):
    # Reduce las iteraciones de PBKDF2 en los tests para acelerar la ejecución
    monkeypatch.setattr(criptografia, "ITERACIONES", 1000)

    carpeta = tmp_path / "data"
    carpeta.mkdir()
    monkeypatch.setattr(base_datos, "CARPETA_DATOS", str(carpeta))
    monkeypatch.setattr(base_datos, "RUTA_DB", str(carpeta / "test.db"))
    monkeypatch.setattr(auditoria, "RUTA_CLAVE_LOG", str(carpeta / "clave_log.key"))
    monkeypatch.setattr(firmas, "RUTA_PUB_ADMIN", str(carpeta / "admin_pub.pem"))

    (carpeta / "admin_pub.pem").write_bytes(pub_a_bytes(par_admin[1]))
    (carpeta / "clave_log.key").write_bytes(os.urandom(32))

    base_datos.crear_taquilla(1)
    base_datos.crear_taquilla(2)

    # Reutiliza el par RSA de prueba para evitar generar claves de 3072 bits en cada test
    monkeypatch.setattr(usuarios, "generacion_claves", lambda: par_usuarios)
    yield


@pytest.fixture
def crear_cliente(par_admin):
    """Crea un usuario de prueba y firma su clave pública por defecto."""
    def _crear(usuario, contrasena="Hola123!", firmada=True):
        usuarios.crear_cuenta(usuario, contrasena)
        if firmada:
            pub_bytes, _ = base_datos.obtener_pub_y_firma(usuario)
            firma = firmar(par_admin[0], datos_a_firmar(usuario, pub_bytes))
            base_datos.guardar_firma(usuario, firma)
    return _crear


@pytest.fixture
def sql():
    """Permite ejecutar consultas SQL directas para simular manipulaciones en la BD."""
    def _sql(consulta, parametros=()):
        con = base_datos.conectar()
        try:
            cur = con.execute(consulta, parametros)
            con.commit()
            return cur.fetchall()
        finally:
            con.close()
    return _sql