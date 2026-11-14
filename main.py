"""
This module provides classes and functions for managing users interaction through the CLI. It
handles user registration, login, and session management for both clients and developers. It 
also provides menus for authenticated users to access their profiles and perform actions based
on their roles
"""

# TODOs:
# TODO: ver la verificacion de desarrollador → firma digital
    # TODO: comprobar que funcione todas las funciones de la clase package
    # TODO: instanciar packages por cada dev y ejecutar todas las funciones necesarias
    # TODO: crear clase servidor que gestione archivos del server y tal
    # TODO: ver cómo el server va a ejecutar create package → el dev prepara los datos de input y el server ejecuta la función de empaquetado y firma
    # TODO: ver cómo guardar clave maestra (podemos mirar ENV, pero va a ser mas facil un archivo y justificar en memoria)


# TODO: usuario debe poder ver los programas subidos y que devs asociados a ellos
# TODO: usuario debe poder descargar el programa y desencriptarlo con su clave AES
# TODO: ver eliminar cuentas → eliminar programas asociados, eliminar sesiones, eliminar datos del usuario

# TODO: Revisar. Actualmente una persona puede registrarse como cliente y desarrollador con el
# mismo email, nombre completo y contraseña, ¿debería ser posible?

import sys
from getpass import getpass
from cryptography.exceptions import InvalidSignature
from manager import ClientManager, DeveloperManager


def get_password(prompt: str = "Contraseña: ") -> str:
    """ Prompt for the password while hiding the input in the terminal """
    try:
        pw = getpass(prompt)
        if pw:
            return pw
    except (OSError, EOFError):
        pass
    return input(prompt)


# MENÚS DE SESIÓN ACTIVA (Extensibles para futuras entregas)

def handle_client_session(session: ClientManager):
    """ Main menu for authenticated clients """
    while session.is_logged_in():
        print("\n========================================")
        print(f"   PANEL CLIENTE | {session.user['name']}")
        print("========================================")
        print("1. Ver mi perfil")
        print("2. Catálogo de programas disponibles (Próximamente)")
        print("3. Cambiar contraseña")
        print("0. Cerrar sesión")

        option = input("\nSeleccione una opción: ").strip()

        if option == "1":
            print("\n--- MI PERFIL ---")
            print(f"ID:     {session.user['id']}")
            print(f"Nombre: {session.user['name']}")
            print(f"Email:  {session.user['email']}")

        elif option == "2":
            # Access the catalog and download module here in the next phase
            print("\n[INFO] El catálogo de programas se implementará en el siguiente módulo.")

        elif option == "3":
            curr_pw = get_password("Contraseña actual: ")
            new_pw = get_password("Nueva contraseña: ")
            try:
                session.change_password(curr_pw, new_pw)
                print("Contraseña actualizada y clave privada recifrada correctamente")
            except ValueError as e:
                print(f"\nError de validación: {e}")
            except InvalidSignature:
                print("\nError: No se pudo descifrar la clave privada en disco con la contraseña facilitada.")
            except (FileNotFoundError, PermissionError) as e:
                print(f"\nError de acceso: No se pudo acceder a la clave en disco ({e.filename}).")

        elif option == "0":
            session.logout()
            print("Sesión cerrada")
            break
        else:
            print("Opción no válida. Intente de nuevo.")


def handle_developer_session(session: DeveloperManager):
    """ Main menu for authenticated developers """
    while session.is_logged_in():
        print("\n========================================")
        print(f" PANEL DESARROLLADOR | {session.user['name']}")
        print("========================================")
        print("1. Ver mi perfil")
        print("2. Publicar nuevo programa protegido (Próximamente)")
        print("3. Mis programas publicados (Próximamente)")
        print("4. Cambiar contraseña")
        print("0. Cerrar sesión")

        option = input("\nSeleccione una opción: ").strip()

        if option == "1":
            print("\n--- MI PERFIL ---")
            print(f"ID:     {session.user['id']}")
            print(f"Nombre: {session.user['name']}")
            print(f"Email:  {session.user['email']}")

        elif option == "2":
            # Invoke the .vlt packager and RSA signer here
            print("\n[INFO] La publicación de programas se implementará en el siguiente módulo.")

        elif option == "3":
            print("\n[INFO] El listado de programas propios se implementará en" \
            "el siguiente módulo.")

        elif option == "4":
            curr_pw = get_password("Contraseña actual: ")
            new_pw = get_password("Nueva contraseña: ")
            try:
                session.change_password(curr_pw, new_pw)
                print("Contraseña actualizada y clave privada recifrada correctamente")
            except ValueError as e:
                print(f"\nError de validación: {e}")
            except InvalidSignature:
                print("\nError: No se pudo descifrar la clave privada en disco con la contraseña facilitada.")
            except (FileNotFoundError, PermissionError) as e:
                print(f"\nError de acceso: No se pudo acceder a la clave en disco ({e.filename}).")

        elif option == "0":
            session.logout()
            print("Sesión cerrada")
            break
        else:
            print("Opción no válida. Intente de nuevo")


# SUBMENÚS DE ACCESO (LOGIN / REGISTRO)

def menu_client():
    """  Customer access menu: login and registration """
    while True:
        print("\n--- ACCESO CLIENTES ---")
        print("1. Iniciar sesión")
        print("2. Registrarse como Cliente")
        print("0. Volver al menú principal")

        option = input("\nSeleccione una opción: ").strip()

        if option == "1":
            email = input("Email: ").strip()
            password = get_password("Contraseña: ")
            try:
                session = ClientManager.login(email, password)
                print(f"\nInicio de sesión correcto. ¡Bienvenido/a, {session.user['name']}!")
                handle_client_session(session)
            except ValueError as e:
                print(f"\nError de acceso: {e}")
            except (FileNotFoundError, PermissionError):
                print("\nError de almacenamiento: No se pudo leer la base de datos de clientes")

        elif option == "2":
            name = input("Nombre completo: ").strip()
            email = input("Email: ").strip()
            password = get_password("Contraseña: ")
            try:
                session = ClientManager.register(name, email, password)
                print("\nRegistro completado. Par de claves RSA generado.")
                handle_client_session(session)
            except ValueError as e:
                print(f"\nError en el registro: {e}")
            except (FileNotFoundError, PermissionError) as e:
                print(f"\nError de almacenamiento: No se pudieron guardar las claves o datos en disco ({e.filename})")

        elif option == "0":
            break
        else:
            print("Opción no válida.")


def menu_developer():
    """ Developer access menu: login and registration """
    while True:
        print("\n--- ACCESO DESARROLLADORES ---")
        print("1. Iniciar sesión")
        print("2. Registrarse como Desarrollador")
        print("0. Volver al menú principal")

        option = input("\nSeleccione una opción: ").strip()

        if option == "1":
            email = input("Email: ").strip()
            password = get_password("Contraseña: ")
            try:
                session = DeveloperManager.login(email, password)
                print(f"\nInicio de sesión correcto. ¡Bienvenido/a, {session.user['name']}!")
                handle_developer_session(session)
            except ValueError as e:
                print(f"\nError de acceso: {e}")
            except (FileNotFoundError, PermissionError):
                print("\nError de almacenamiento: No se pudo leer la base de datos de desarrolladores")

        elif option == "2":
            name = input("Nombre completo: ").strip()
            email = input("Email: ").strip()
            password = get_password("Contraseña: ")
            try:
                session = DeveloperManager.register(name, email, password)
                print("\nRegistro completado. Par de claves RSA generado")
                handle_developer_session(session)
            except ValueError as e:
                print(f"\nError en el registro: {e}")
            except (FileNotFoundError, PermissionError) as e:
                print(f"\nError de almacenamiento: No se pudieron guardar las claves o datos en disco ({e.filename})")

        elif option == "0":
            break
        else:
            print("Opción no válida")


def main():
    """  DRM CLI application main menu """
    while True:
        print("\n========================================")
        print("               DRM - CLI                ")
        print("========================================")
        print("1. Entrar como CLIENTE")
        print("2. Entrar como DESARROLLADOR")
        print("0. Salir de la aplicación")

        choice = input("\nSeleccione una opción: ").strip()

        if choice == "1":
            menu_client()
        elif choice == "2":
            menu_developer()
        elif choice == "0":
            print("\nSaliendo de DRM...")
            sys.exit(0)
        else:
            print("Opción no válida")

if __name__ == "__main__":
    main()

