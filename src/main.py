# Punto de entrada de la aplicacion y menu interactivo por consola.

from src.auth import registrar, iniciar_sesion


def main():
    while True:
        opcion = input(
            "\n1) Registrarse\n"
            "2) Iniciar sesión\n"
            "3) Salir\n"
            "Selecciona número: "
        )

        if opcion == "1":
            registrar()

        elif opcion == "2":
            sesion = iniciar_sesion()

            if sesion:
                usuario, rol = sesion
                print(f"Bienvenido, {usuario} ({rol})")

        elif opcion == "3":
            break

        else:
            print("Opción no válida")


if __name__ == "__main__":
    main()
