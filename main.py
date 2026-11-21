"""
This module provides classes and functions for managing user interaction through the CLI.
It delegates authentication, master key initialization, package creation, and cryptographic
verification to the central Server singleton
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

import sys
from getpass import getpass

from cryptography.exceptions import InvalidSignature, InvalidTag

from manager import ClientManager, DeveloperManager
from server.server import Server
from users.client import Client
from users.developer import Developer


def get_password(prompt: str = "Contraseña: ") -> str:
    """ Prompt for a password while hiding input in the terminal """
    try:
        pw = getpass(prompt)
        if pw:
            return pw
    except (OSError, EOFError):
        pass
    return input(prompt)


# MENÚS DE SESIÓN ACTIVA


def handle_client_session(session: ClientManager, server: Server) -> None:
    """Main menu for authenticated clients."""
    local_client = Client.from_session(session)
    while session.is_logged_in():
        print("\n========================================")
        print(f"   PANEL CLIENTE | {session.user['name']}")
        print("========================================")
        print("1. Ver mi perfil")
        print("2. Catálogo de programas y descarga verificada")
        print("3. Cambiar contraseña")
        print("0. Cerrar sesión")

        option = input("\nSeleccione una opción: ").strip()

        if option == "1":
            print("\n--- MI PERFIL ---")
            print(f"ID:     {session.user['id']}")
            print(f"Nombre: {session.user['name']}")
            print(f"Email:  {session.user['email']}")

        elif option == "2":
            catalog = server.list_catalog()
            if not catalog:
                print("\n[INFO] No hay programas publicados en el catálogo todavía.")
                continue

            print("\n--- CATÁLOGO DE PROGRAMAS DISPONIBLES ---")
            for idx, item in enumerate(catalog, start=1):
                badge = "[VERIFICADO]" if item["developer_verified"] else "[NO VERIFICADO]"
                print(
                    f"{idx}. {item['name']} | Autor: {item['developer_name']} {badge} "
                    f"(ID: {item['id'][:8]}...)"
                )

            selection = input(
                "\nSeleccione el número del programa a descargar (0 para volver): "
            ).strip()
            if selection == "0":
                continue

            if not selection.isdigit() or not (1 <= int(selection) <= len(catalog)):
                print("\nSelección no válida.")
                continue

            selected = catalog[int(selection) - 1]
            client_pw = get_password(
                "Introduzca su contraseña para descifrar su clave privada RSA: "
            )
            custom_dir = input(
                "Carpeta de destino (Pulse Enter para usar 'downloads/'): "
            ).strip().strip('"').strip("'")

            try:
                personalized_vlt, record = server.prepare_client_package(
                    client_session=session,
                    program_id=str(selected["id"]),
                    client_public_key=local_client.get_public_key(),
                )
                vlt_path, binary_path, _ = local_client.receive_package(
                    personalized_vlt_bytes=personalized_vlt,
                    private_key_password=client_pw,
                    output_dir=custom_dir or None,
                    suggested_name=str(record["name"]),
                )
                print("\n[OK] Descarga y verificación criptográfica completadas:")
                print("  - Firma digital del desarrollador (RSA-PSS): VÁLIDA")
                print("  - Integridad y descifrado del binario (AES-256-GCM): VÁLIDOS")
                print(f"  - Paquete .vlt guardado en: {vlt_path}")
                print(f"  - Archivo descifrado en:    {binary_path}")
            except InvalidSignature:
                print(
                    "\n[ALERTA DE SEGURIDAD] Firma digital inválida. El paquete puede haber "
                    "sido manipulado o no pertenece al desarrollador registrado."
                )
            except InvalidTag:
                print(
                    "\n[ALERTA DE SEGURIDAD] Fallo de integridad AES-GCM. El binario cifrado "
                    "ha sido alterado."
                )
            except ValueError as e:
                print(f"\nError al descifrar o validar el paquete (¿contraseña incorrecta?): {e}")
            except (FileNotFoundError, PermissionError) as e:
                print(f"\nError de acceso a archivos: {e}")

        elif option == "3":
            curr_pw = get_password("Contraseña actual: ")
            new_pw = get_password("Nueva contraseña: ")
            try:
                session.change_password(curr_pw, new_pw)
                print("Contraseña actualizada y clave privada recifrada correctamente.")
            except ValueError as e:
                print(f"\nError de validación: {e}")
            except (FileNotFoundError, PermissionError) as e:
                print(f"\nError de acceso: No se pudo acceder a la clave en disco ({e.filename}).")

        elif option == "0":
            session.logout()
            print("Sesión cerrada.")
            break
        else:
            print("Opción no válida. Intente de nuevo.")


def handle_developer_session(session: DeveloperManager, server: Server) -> None:
    """ Main menu for authenticated developers """
    local_developer = Developer.from_session(session)
    while session.is_logged_in():
        print("\n========================================")
        print(f" PANEL DESARROLLADOR | {session.user['name']}")
        print("========================================")
        print("1. Ver mi perfil")
        print("2. Publicar nuevo programa protegido")
        print("3. Mis programas publicados")
        print("4. Cambiar contraseña")
        print("0. Cerrar sesión")

        option = input("\nSeleccione una opción: ").strip()

        if option == "1":
            verified_str = "Sí" if session.user.get("verified") else "No"
            print("\n--- MI PERFIL ---")
            print(f"ID:         {session.user['id']}")
            print(f"Nombre:     {session.user['name']}")
            print(f"Email:      {session.user['email']}")
            print(f"Verificado: {verified_str}")

        elif option == "2":
            raw_path = input("Ruta del archivo a publicar: ").strip().strip('"').strip("'")
            prog_name = input(
                "Nombre del programa en el catálogo (Enter para usar el nombre del archivo): "
            ).strip()
            dev_pw = get_password(
                "Confirme su contraseña para firmar con su clave privada RSA: "
            )

            try:
                record = local_developer.prepare_package(
                    server=server,
                    program_name=prog_name,
                    binary_path=raw_path,
                    private_key_password=dev_pw,
                )
                print("\n[OK] Programa cifrado, firmado y publicado en el catálogo:")
                print(f"  - ID Programa: {record['id']}")
                print(f"  - Nombre:      {record['name']}")
                print(f"  - Paquete:     {record['encrypted_package_path']}")
            except FileNotFoundError as e:
                print(f"\nError: {e}")
            except ValueError as e:
                print(f"\nError al firmar o empaquetar (¿contraseña incorrecta?): {e}")
            except PermissionError as e:
                print(f"\nError de permisos al leer o guardar archivos: {e}")

        elif option == "3":
            my_programs = server.get_developer_programs(session)
            if not my_programs:
                print("\n[INFO] Aún no has publicado ningún programa.")
            else:
                print("\n--- MIS PROGRAMAS PUBLICADOS ---")
                for idx, prog in enumerate(my_programs, start=1):
                    print(f"{idx}. {prog['name']} (ID: {prog['id']})")

        elif option == "4":
            curr_pw = get_password("Contraseña actual: ")
            new_pw = get_password("Nueva contraseña: ")
            try:
                session.change_password(curr_pw, new_pw)
                print("Contraseña actualizada y clave privada recifrada correctamente.")
            except ValueError as e:
                print(f"\nError de validación: {e}")
            except (FileNotFoundError, PermissionError) as e:
                print(f"\nError de acceso: No se pudo acceder a la clave en disco ({e.filename}).")

        elif option == "0":
            session.logout()
            print("Sesión cerrada.")
            break
        else:
            print("Opción no válida. Intente de nuevo.")


# SUBMENÚS DE ACCESO (LOGIN / REGISTRO)

def menu_client(server: Server) -> None:
    """Customer access menu: login and registration."""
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
                session = server.login_client(email, password)
                print(f"\nInicio de sesión correcto. ¡Bienvenido/a, {session.user['name']}!")
                handle_client_session(session, server)
            except ValueError as e:
                print(f"\nError de acceso: {e}")
            except (FileNotFoundError, PermissionError):
                print("\nError de almacenamiento: No se pudo leer la base de datos de clientes.")

        elif option == "2":
            name = input("Nombre completo: ").strip()
            email = input("Email: ").strip()
            password = get_password("Contraseña: ")
            try:
                session = server.register_client(name, email, password)
                print("\nRegistro completado. Par de claves RSA generado.")
                handle_client_session(session, server)
            except ValueError as e:
                print(f"\nError en el registro: {e}")
            except (FileNotFoundError, PermissionError) as e:
                print(
                    f"\nError de almacenamiento: No se pudieron guardar las claves o datos en disco ({e.filename})."
                )

        elif option == "0":
            break
        else:
            print("Opción no válida.")


def menu_developer(server: Server) -> None:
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
                session = server.login_developer(email, password)
                print(f"\nInicio de sesión correcto. ¡Bienvenido/a, {session.user['name']}!")
                handle_developer_session(session, server)
            except ValueError as e:
                print(f"\nError de acceso: {e}")
            except (FileNotFoundError, PermissionError):
                print(
                    "\nError de almacenamiento: No se pudo leer la base de datos de desarrolladores."
                )

        elif option == "2":
            name = input("Nombre completo: ").strip()
            email = input("Email: ").strip()
            password = get_password("Contraseña: ")
            try:
                session = server.register_developer(name, email, password)
                print("\nRegistro completado. Par de claves RSA generado.")
                handle_developer_session(session, server)
            except ValueError as e:
                print(f"\nError en el registro: {e}")
            except (FileNotFoundError, PermissionError) as e:
                print(
                    f"\nError de almacenamiento: No se pudieron guardar las claves o datos en disco ({e.filename})."
                )

        elif option == "0":
            break
        else:
            print("Opción no válida.")


def main() -> None:
    """ DRM CLI application main entry point """
    try:
        server = Server()
    except (ValueError, OSError) as e:
        print(f"[ERROR CRÍTICO] No se pudo inicializar el servidor DRM: {e}")
        sys.exit(1)

    while True:
        print("\n========================================")
        print("               DRM - CLI                ")
        print("========================================")
        print("1. Entrar como CLIENTE")
        print("2. Entrar como DESARROLLADOR")
        print("0. Salir de la aplicación")

        choice = input("\nSeleccione una opción: ").strip()

        if choice == "1":
            menu_client(server)
        elif choice == "2":
            menu_developer(server)
        elif choice == "0":
            print("\nSaliendo de DRM...")
            sys.exit(0)
        else:
            print("Opción no válida.")


if __name__ == "__main__":
    main()
