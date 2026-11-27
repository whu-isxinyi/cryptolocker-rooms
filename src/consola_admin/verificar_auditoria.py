"""
Comprobación de integridad del log de auditoría mediante HMAC-SHA256 encadenado.

Ejecución desde la raíz:
    python -m src.consola_admin.verificar_auditoria
"""
from src.servicios.auditoria import verificar_cadena, AuditoriaError


def main():
    try:
        ok, dato = verificar_cadena()
    except AuditoriaError as e:
        print(f"No se puede verificar: {e}")
        return

    if ok:
        print(f"Historial ÍNTEGRO ({dato} líneas verificadas, HMAC-SHA256 encadenado)")
    else:
        print(f"¡MANIPULACIÓN DETECTADA! La cadena se rompe en la línea {dato}")


if __name__ == "__main__":
    main()