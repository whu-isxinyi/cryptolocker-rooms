import pytest

from src.base.criptografia import pub_a_bytes
from src.base.base_datos import leer_auditoria
from src.servicios import taquillas
from src.servicios.taquillas import (
    reservar, ver_codigo, abrir_por_codigo, devolver, ReservaError,
)
from src.servicios.usuarios import autenticar

PASADO = "2000-01-01T00:00:00+00:00"


def _privada(usuario):
    return autenticar(usuario, "Hola123!")[2]


# ---------- Pruebas positivas ----------
def test_reservar_devuelve_una_taquilla(crear_cliente):
    crear_cliente("ana")
    assert reservar("ana") == 1


def test_el_usuario_ve_su_codigo_de_8_digitos(crear_cliente):
    crear_cliente("ana")
    reservar("ana")
    taquilla, codigo, usado = ver_codigo("ana", _privada("ana"))
    assert taquilla == 1
    assert len(codigo) == 8 and codigo.isdigit()
    assert usado is False


def test_abrir_con_el_codigo_correcto(crear_cliente):
    crear_cliente("ana")
    reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    assert abrir_por_codigo(codigo) == 1


def test_dos_usuarios_reciben_taquillas_distintas(crear_cliente):
    crear_cliente("ana")
    crear_cliente("luis")
    assert reservar("ana") != reservar("luis")


# ---------- Firma de la clave pública ----------
def test_usuario_sin_firma_no_puede_reservar(crear_cliente):
    crear_cliente("ana", firmada=False)
    with pytest.raises(ReservaError):
        reservar("ana")


def test_clave_publica_cambiada_en_la_bd_se_rechaza(crear_cliente, sql, par_admin):
    crear_cliente("ana")
    # Un atacante pone SU clave pública en lugar de la de Ana
    clave_atacante = pub_a_bytes(par_admin[1])
    sql("UPDATE usuarios SET clave_publica = ? WHERE usuario = ?", (clave_atacante, "ana"))
    with pytest.raises(ReservaError):
        reservar("ana")


def test_firma_alterada_se_rechaza(crear_cliente, sql):
    crear_cliente("ana")
    firma = bytearray(sql("SELECT firma_clave_publica FROM usuarios WHERE usuario = ?", ("ana",))[0][0])
    firma[0] ^= 1
    sql("UPDATE usuarios SET firma_clave_publica = ? WHERE usuario = ?", (bytes(firma), "ana"))
    with pytest.raises(ReservaError):
        reservar("ana")


# ---------- Reglas de reserva ----------
def test_solo_una_reserva_vigente_por_usuario(crear_cliente):
    crear_cliente("ana")
    reservar("ana")
    with pytest.raises(ReservaError):
        reservar("ana")


def test_sin_taquillas_libres(crear_cliente):
    for nombre in ("ana", "luis", "marta"):     # hay 2 taquillas
        crear_cliente(nombre)
    reservar("ana")
    reservar("luis")
    with pytest.raises(ReservaError):
        reservar("marta")


def test_devolver_libera_la_taquilla(crear_cliente):
    crear_cliente("ana")
    reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    devolver("ana")
    with pytest.raises(ReservaError):
        abrir_por_codigo(codigo)                # el código ya no vale


# ---------- Privacidad del código ----------
def test_otra_privada_no_puede_leer_el_codigo(crear_cliente, par_admin):
    crear_cliente("ana")
    reservar("ana")
    with pytest.raises(ReservaError):
        ver_codigo("ana", par_admin[0])          # una privada que no es la de Ana


def test_el_codigo_no_se_guarda_en_claro(crear_cliente, sql):
    crear_cliente("ana")
    reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    fila = sql("SELECT codigo_cifrado, hash_codigo FROM reservas")[0]
    assert codigo.encode() not in fila[0]
    assert codigo.encode() not in fila[1]


def test_el_codigo_no_aparece_en_el_log(crear_cliente):
    crear_cliente("ana")
    reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    abrir_por_codigo(codigo)
    for _fecha, evento, _tag in leer_auditoria():
        assert codigo not in evento


# ---------- Replay y errores al abrir ----------
def test_replay_codigo_ya_usado(crear_cliente):
    crear_cliente("ana")
    reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    assert abrir_por_codigo(codigo) == 1
    with pytest.raises(ReservaError):            # el mismo código otra vez
        abrir_por_codigo(codigo)


def test_codigo_incorrecto(crear_cliente):
    crear_cliente("ana")
    reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    otro = "00000000" if codigo != "00000000" else "11111111"
    with pytest.raises(ReservaError):
        abrir_por_codigo(otro)


@pytest.mark.parametrize("codigo", ["", "123", "abcdefgh", "123456789", "1234 678"])
def test_formato_de_codigo_invalido(codigo):
    with pytest.raises(ReservaError):
        abrir_por_codigo(codigo)


def test_codigo_caducada(crear_cliente, sql):
    crear_cliente("ana")
    reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    sql("UPDATE reservas SET caduca_en = ?", (PASADO,))
    with pytest.raises(ReservaError):
        abrir_por_codigo(codigo)

def test_reserva_caducada_no_tiene_reserva_activa(entorno_taquillas):
    usuario = entorno_taquillas["usuario"]
    password = entorno_taquillas["password"]

    taquillas_srv.reservar(usuario)
    _, _, clave_priv = usuarios_srv.autenticar(usuario, password)
    _poner_caducidad(entorno_taquillas["ruta_db"], usuario, horas_delta=-25)

    ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    assert bd.reserva_activa(usuario, ahora) is None
    with pytest.raises(taquillas_srv.ReservaError):
        taquillas_srv.ver_codigo(usuario, clave_priv)


def test_reserva_caducada_libera_taquilla_y_rechaza_codigo(entorno_taquillas):
    usuario = entorno_taquillas["usuario"]
    password = entorno_taquillas["password"]

    taquilla = taquillas_srv.reservar(usuario)
    _, _, clave_priv = usuarios_srv.autenticar(usuario, password)
    _, codigo, _ = taquillas_srv.ver_codigo(usuario, clave_priv)

    _poner_caducidad(entorno_taquillas["ruta_db"], usuario, horas_delta=-25)

    ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    assert bd.taquilla_libre(ahora) == taquilla
    with pytest.raises(taquillas_srv.ReservaError):
        taquillas_srv.abrir_por_codigo(codigo)

# ---------- Límite de 3 intentos ----------
# Estos tests se activan solos cuando exista taquillas.abrir(taquilla, codigo).
# Con abrir_por_codigo NO se puede contar el fallo, porque no sabe de quién es.
abrir = getattr(taquillas, "abrir", None)
requiere_abrir = pytest.mark.skipif(abrir is None, reason="no existe taquillas.abrir()")


@requiere_abrir
def test_tres_fallos_bloquean_la_taquilla(crear_cliente):
    crear_cliente("ana")
    taquilla = reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    for _ in range(taquillas.MAX_INTENTOS_CODIGO):
        with pytest.raises(ReservaError):
            abrir(taquilla, "00000000" if codigo != "00000000" else "11111111")
    with pytest.raises(ReservaError):            # ni el código correcto sirve ya
        abrir(taquilla, codigo)


@requiere_abrir
def test_abrir_con_taquilla_y_codigo_correctos(crear_cliente):
    crear_cliente("ana")
    taquilla = reservar("ana")
    _, codigo, _ = ver_codigo("ana", _privada("ana"))
    assert abrir(taquilla, codigo) is True