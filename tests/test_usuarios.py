import pytest
from datetime import datetime, timedelta, timezone

from src.base.base_datos import obtener_usuario, establecer_bloqueo
from src.servicios.usuarios import (
    crear_cuenta, autenticar, MAX_INTENTOS,
    DatosInvalidos, CredencialesIncorrectas, CuentaBloqueada,
)


def _hace_un_minuto() -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec="seconds")


# ---------- Pruebas positivas ----------
def test_registro_y_login_correctos(crear_cliente):
    crear_cliente("ana")
    usuario, rol, priv = autenticar("ana", "Hola123!")
    assert usuario == "ana"
    assert rol == "CLIENTE"
    assert priv is not None            # la privada se recupera en memoria


def test_la_contrasena_no_se_guarda_en_claro(crear_cliente):
    crear_cliente("ana")
    hash_guardado = obtener_usuario("ana")[0]
    assert b"Hola123!" not in hash_guardado
    assert len(hash_guardado) == 48    # sal (16) + hash (32)


# ---------- Política de contraseñas y usuarios ----------
@pytest.mark.parametrize("contrasena", [
    "Ab1!",              # demasiado corta
    "sinmayuscula1!",    # falta mayúscula
    "SINMINUSCULA1!",    # falta minúscula
    "SinNumeros!!",      # falta número
    "SinSimbolo123",     # falta símbolo
])
def test_contrasena_debil_se_rechaza(contrasena):
    with pytest.raises(DatosInvalidos):
        crear_cuenta("ana", contrasena)


@pytest.mark.parametrize("usuario", ["", "ab", "con espacios", "raro;--"])
def test_usuario_no_valido_se_rechaza(usuario):
    with pytest.raises(DatosInvalidos):
        crear_cuenta(usuario, "Hola123!")


def test_usuario_duplicado_se_rechaza(crear_cliente):
    crear_cliente("ana")
    with pytest.raises(DatosInvalidos):
        crear_cuenta("ana", "Otra123!")


# ---------- Pruebas negativas de login ----------
def test_contrasena_incorrecta(crear_cliente):
    crear_cliente("ana")
    with pytest.raises(CredencialesIncorrectas):
        autenticar("ana", "Mala123!")


def test_usuario_inexistente_da_el_mismo_error(crear_cliente):
    # No debe revelar si el usuario existe
    with pytest.raises(CredencialesIncorrectas):
        autenticar("nadie", "Hola123!")


def test_inyeccion_sql_en_el_usuario(crear_cliente):
    crear_cliente("ana")
    with pytest.raises(CredencialesIncorrectas):
        autenticar("ana' OR '1'='1", "Hola123!")


# ---------- Bloqueo temporal ----------
def test_cuenta_se_bloquea_tras_demasiados_fallos(crear_cliente):
    crear_cliente("ana")
    for _ in range(MAX_INTENTOS):
        with pytest.raises(CredencialesIncorrectas):
            autenticar("ana", "Mala123!")
    # Ahora ni siquiera la contraseña CORRECTA entra
    with pytest.raises(CuentaBloqueada):
        autenticar("ana", "Hola123!")


def test_cuenta_se_desbloquea_al_pasar_el_tiempo(crear_cliente):
    crear_cliente("ana")
    for _ in range(MAX_INTENTOS):
        with pytest.raises(CredencialesIncorrectas):
            autenticar("ana", "Mala123!")
    # Simulamos que el bloqueo caducó hace un minuto
    establecer_bloqueo("ana", _hace_un_minuto())
    usuario, _, _ = autenticar("ana", "Hola123!")
    assert usuario == "ana"
    assert obtener_usuario("ana")[1] == 0     # contador reiniciado


def test_login_correcto_reinicia_el_contador(crear_cliente):
    crear_cliente("ana")
    for _ in range(MAX_INTENTOS - 1):
        with pytest.raises(CredencialesIncorrectas):
            autenticar("ana", "Mala123!")
    autenticar("ana", "Hola123!")
    assert obtener_usuario("ana")[1] == 0


# ---------- Manipulación de la base de datos ----------
def test_privada_cifrada_manipulada_se_rechaza(crear_cliente, sql):
    crear_cliente("ana")
    fila = sql("SELECT clave_priv_cifrada FROM usuarios WHERE usuario = ?", ("ana",))
    alterado = bytearray(fila[0][0])
    alterado[-1] ^= 1
    sql("UPDATE usuarios SET clave_priv_cifrada = ? WHERE usuario = ?",
        (bytes(alterado), "ana"))
    with pytest.raises(CredencialesIncorrectas):
        autenticar("ana", "Hola123!")


def test_privada_de_otro_usuario_no_se_acepta(crear_cliente, sql):
    # El AAD ata la privada a su usuario: copiarla a otra cuenta falla
    crear_cliente("ana")
    crear_cliente("luis")
    privada_ana = sql("SELECT clave_priv_cifrada FROM usuarios WHERE usuario = ?", ("ana",))[0][0]
    sql("UPDATE usuarios SET clave_priv_cifrada = ? WHERE usuario = ?", (privada_ana, "luis"))
    with pytest.raises(CredencialesIncorrectas):
        autenticar("luis", "Hola123!")