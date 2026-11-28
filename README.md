# Sistema DRM — Distribución Segura de Software

Aplicación de línea de comandos (CLI) desarrollada en Python que simula una tienda de distribución segura de ejecutables con protección **DRM (*Digital Rights Management*)**. El sistema permite a los **Desarrolladores** publicar programas cifrados y firmados digitalmente, y a los **Clientes** consultar el catálogo, verificar la autoría e integridad de los paquetes y descifrarlos localmente de forma asíncrona ($A \rightarrow S \rightarrow B$).

---

## Arquitectura Criptográfica

El sistema emplea **criptografía híbrida (*Envelope Encryption*)** y verificación previa al descifrado (*Verify-then-Decrypt*) mediante la librería `cryptography`:

| Componente | Algoritmo / Estándar | Parámetros y Propósito |
| :--- | :--- | :--- |
| **Autenticación** | `PBKDF2-HMAC-SHA256` | *Salt* aleatorio de 16 bytes (`os.urandom`), `600_000` iteraciones, clave derivada de 32 bytes. Verificación en tiempo constante. |
| **Cifrado de binarios** | `AES-256-GCM` (AEAD) | Clave simétrica efímera de 256 bits por programa, *nonce* aleatorio de 12 bytes y *tag* de autenticación de 16 bytes. |
| **Encapsulado de clave** | `RSA-2048` + `OAEP` | Exponente `65537`, relleno `OAEP` con `MGF1(SHA-256)`. Protege la clave AES para el servidor y, posteriormente, para cada cliente. |
| **Firma digital** | `RSA-2048` + `PSS` | `MGF1(SHA-256)` con longitud máxima de *salt*. Firma el manifiesto JSON canónico (`manifest.json`) garantizando autoría e integridad. |
| **Custodia de claves** | `PEM` / `PKCS#8` | Claves privadas de usuarios cifradas en reposo con su contraseña (`BestAvailableEncryption`). |

### Estructura del contenedor `.vlt`
Cada programa distribuido se empaqueta en un archivo ZIP con extensión `.vlt` compuesto por cinco ficheros:
1. `encrypted-program.bin`: Binario cifrado con AES-256-GCM (`nonce || ciphertext || tag`).
2. `encrypted-aes-key.bin`: Clave simétrica AES-256 encapsulada con RSA-OAEP (para el servidor en almacén, o personalizada para el cliente en descarga).
3. `sender-public-key.pem`: Clave pública RSA-2048 del desarrollador autor.
4. `manifest.json`: Metadatos del programa, algoritmos y hashes `SHA-256` serializados de forma canónica.
5. `signature.bin`: Firma digital RSA-PSS generada por el desarrollador sobre `manifest.json`.

---

## Estructura del Proyecto

```text
Criptografia-ProyectoDRM/
├── config/
│   └── data_config.py           # Rutas dinámicas de almacenes, claves y paquetes
├── packages/
│   └── package.py               # Creación, firma, verificación y descifrado de .vlt
├── server/
│   └── server.py                # Fachada Singleton Server (catálogo y re-encapsulado)
├── stores/
│   ├── base_store.py            # Persistencia base en JSON con validación de esquema
│   ├── binary_program_store.py  # Catálogo de paquetes publicados
│   ├── client_store.py          # Registro de clientes
│   └── developer_store.py       # Registro de desarrolladores
├── tests/
│   ├── base.py                  # Sandbox aislado en disco y fábrica dinámica de datos
│   ├── test_crypto_primitives.py # Pruebas unitarias de primitivas criptográficas
│   ├── test_drm_lifecycle.py    # Pruebas de integración del ciclo de vida DRM
│   └── test_security_boundaries.py # Pruebas negativas frente a ataques y manipulación
├── users/
│   ├── user.py                  # Clase base de usuario
│   ├── client.py                # Operaciones locales del cliente (verificación/descifrado)
│   └── developer.py             # Operaciones locales del desarrollador (firma/empaquetado)
├── utils/
│   └── crypto.py                # Primitivas criptográficas (PBKDF2, AES-GCM, RSA-OAEP/PSS)
├── main.py                      # Punto de entrada CLI
├── manager.py                   # Gestión de registro, login, sesiones y cambio de clave
└── requirements.txt             # Dependencias del proyecto
```

---

## Instalación y Ejecución desde un Entorno Limpio

1. **Clonar el repositorio y entrar en el directorio:**
   ```bash
   git clone <URL_DEL_REPOSITORIO>
   cd Criptografia-ProyectoDRM
   ```

2. **Crear y activar un entorno virtual de Python (Python 3.12+ recomendado):**
   ```bash
   python -m venv .venv
   ```
   * En **Windows** (PowerShell / CMD):
     ```bash
     .venv\Scripts\activate
     ```
   * En **Linux / macOS**:
     ```bash
     source .venv/bin/activate
     ```

3. **Instalar las dependencias:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Ejecutar la batería de pruebas automatizadas (16 tests):**
   ```bash
   python -m unittest discover -s tests -v
   ```

5. **Iniciar la aplicación CLI:**
   ```bash
   python main.py
   ```
