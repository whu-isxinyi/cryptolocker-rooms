"""Punto de entrada: menú interactivo por consola (demo de la defensa).

Ejecutar desde la raíz:  python -m src.main
El administrador NO usa este menú: usa los scripts de src/consola_admin/.
"""
from getpass import getpass

from src.servicios.usuarios import registrar, iniciar_sesion
from src.servicios.taquillas import reservar, ver_codigo, devolver, abrir, ReservaError


def menu_sesion(usuario: str, rol: str, clave_privada):
    """Menú tras el login. La clave privada solo vive en esta función (memoria)."""
    while True:
        opcion = input(
            f"\n--- Sesión de {usuario} ({rol}) ---\n"
            "1) Reservar taquilla\n"
            "2) Ver mi código\n"
            "3) Devolver taquilla\n"
            "4) Cerrar sesión\n"
            "Selecciona número: "
        )
        try:
            if opcion == "1":
                print(f"Reservada la taquilla {reservar(usuario)} durante 24 horas")
            elif opcion == "2":
                taquilla, codigo = ver_codigo(usuario, clave_privada)
                print(f"Taquilla {taquilla} - código: {codigo}")
            elif opcion == "3":
                devolver(usuario)
                print("Taquilla devuelta")
            elif opcion == "4":
                break
            else:
                print("Opción no válida")
        except ReservaError as e:
            # Errores de negocio: se muestra el mensaje, nunca un traceback
            print(f"Error: {e}")
    # Al salir, esta función termina y la privada desaparece de memoria.
    # (La variable local se libera al terminar la función.)


def terminal_taquilla():
    """Simula el teclado de la taquilla física: número + código, SIN login."""
    try:
        numero = int(input("Número de taquilla: "))
    except ValueError:
        print("Número no válido")
        return
    codigo = getpass("Código de 8 dígitos: ")   # oculto, como un teclado real
    try:
        if abrir(numero, codigo):
            print(f"Taquilla {numero} ABIERTA")
    except ReservaError as e:
        print(f"Error: {e}")


def main():
    while True:
        opcion = input(
            "\n=== CryptoLocker Room ===\n"
            "1) Registrarse\n"
            "2) Iniciar sesión\n"
            "3) Abrir taquilla (terminal)\n"
            "4) Salir\n"
            "Selecciona número: "
        )
        if opcion == "1":
            registrar()
        elif opcion == "2":
            sesion = iniciar_sesion()          # (usuario, rol, clave_privada) o None
            if sesion:
                usuario, rol, clave_privada = sesion
                menu_sesion(usuario, rol, clave_privada)
                clave_privada = None           # borramos la referencia a la privada
        elif opcion == "3":
            terminal_taquilla()
        elif opcion == "4":
            break
        else:
            print("Opción no válida")


if __name__ == "__main__":
    main()