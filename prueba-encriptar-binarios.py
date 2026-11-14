"""Ejemplo mínimo de cifrado de binarios con AES-GCM."""

import os
from pathlib import Path
from typing import Tuple, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


BinaryPath = Union[str, Path]
NONCE_SIZE = 12


def encrypt_binary(binary_path: BinaryPath) -> Tuple[Path, bytes]:
    """Cifra un binario y devuelve la ruta de salida y la clave AES.

    El archivo generado contiene el nonce seguido del texto cifrado y su tag
    de autenticación. La clave se devuelve para que el ejemplo pueda probarse;
    en una aplicación real debe almacenarse o entregarse por un canal seguro.
    """
    input_path = Path(binary_path)
    data = input_path.read_bytes()

    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)
    encrypted_data = AESGCM(key).encrypt(nonce, data, None)

    output_path = input_path.with_name(input_path.name + ".enc")
    output_path.write_bytes(nonce + encrypted_data)

    return output_path, key


def decrypt_binary(encrypted_path: BinaryPath, key: bytes) -> Path:
    """Descifra un archivo generado por :func:`encrypt_binary`.

    El resultado se guarda con el mismo nombre y la extensión ``.dec`` para
    no sobrescribir ni el archivo cifrado ni el original.
    """
    input_path = Path(encrypted_path)
    encrypted_data = input_path.read_bytes()

    if len(encrypted_data) < NONCE_SIZE + 16:
        raise ValueError("El archivo cifrado no contiene un nonce y un tag válidos")

   
    nonce = encrypted_data[:NONCE_SIZE]
    ciphertext = encrypted_data[NONCE_SIZE:]
    data = AESGCM(key).decrypt(nonce, ciphertext, None)

    output_path = input_path.with_name(input_path.name + ".dec")
    output_path.write_bytes(data)
    return output_path


if __name__ == "__main__":
    # # # Ejemplo de uso
    # binary_file = "rufus-4.9p.exe"  # Reemplaza con la ruta de tu binario
    # encrypted_file, aes_key = encrypt_binary(binary_file)
    # print(f"Archivo cifrado: {encrypted_file}")
    # print(f"Clave AES (hex): {aes_key.hex()}\n")

    encrypted_file = "rufus-4.9p.exe.enc"  # Reemplaza con la ruta de tu binario cifrado
    aes_key_hex = input("Ingrese la clave AES (hex): \n").strip()
    aes_key = bytes.fromhex(aes_key_hex)
    decrypted_file = decrypt_binary(encrypted_file, aes_key)
    print(f"Archivo descifrado: {decrypted_file}")