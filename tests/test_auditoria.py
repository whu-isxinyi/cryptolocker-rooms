import os
import pytest

from src.servicios import auditoria
from src.servicios.auditoria import registrar_evento, verificar_cadena, AuditoriaError


def test_log_vacio_es_integro():
    assert verificar_cadena() == (True, 0)


def test_cadena_integra(sql):
    registrar_evento("LOGIN usuario=ana")
    registrar_evento("RESERVA usuario=ana taquilla=1")
    registrar_evento("APERTURA_OK taquilla=1")
    assert verificar_cadena() == (True, 3)


def test_linea_editada_se_detecta(sql):
    for e in ("evento uno", "evento dos", "evento tres"):
        registrar_evento(e)
    sql("UPDATE auditoria SET evento = 'evento falso' WHERE id = 2")
    assert verificar_cadena() == (False, 2)


def test_tag_alterado_se_detecta(sql):
    for e in ("evento uno", "evento dos"):
        registrar_evento(e)
    sql("UPDATE auditoria SET tag = ? WHERE id = 1", (b"\x00" * 32,))
    assert verificar_cadena() == (False, 1)


def test_linea_borrada_se_detecta(sql):
    for e in ("evento uno", "evento dos", "evento tres"):
        registrar_evento(e)
    sql("DELETE FROM auditoria WHERE id = 2")
    ok, linea = verificar_cadena()
    assert ok is False


def test_lineas_reordenadas_se_detectan(sql):
    for e in ("evento uno", "evento dos", "evento tres"):
        registrar_evento(e)
    # Intercambiamos los textos de las líneas 2 y 3, dejando los tags donde están
    sql("UPDATE auditoria SET evento = 'evento tres' WHERE id = 2")
    sql("UPDATE auditoria SET evento = 'evento dos' WHERE id = 3")
    ok, _ = verificar_cadena()
    assert ok is False


def test_sin_clave_log_no_se_registra_en_silencio():
    os.remove(auditoria.RUTA_CLAVE_LOG)
    with pytest.raises(AuditoriaError):
        registrar_evento("algo")


def test_clave_log_de_tamano_incorrecto(tmp_path):
    with open(auditoria.RUTA_CLAVE_LOG, "wb") as f:
        f.write(b"corta")
    with pytest.raises(AuditoriaError):
        registrar_evento("algo")