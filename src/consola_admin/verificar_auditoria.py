"""El admin comprueba que el historial no ha sido manipulado.
Ejecutar desde la raíz:  python -m src.consola_admin.verificar_auditoria"""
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
        # Mensaje claro: el admin debe saber DÓNDE se rompe la cadena
        print(f"¡MANIPULACIÓN DETECTADA! La cadena se rompe en la línea {dato}")


if __name__ == "__main__":
    main()