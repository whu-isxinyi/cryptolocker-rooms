# 🔐 CryptoLocker Rooms

Aplicación de gestión segura desarrollada en **Python** para la práctica final de **Criptografía y Seguridad Informática (UC3M)**. El sistema implementa mecanismos criptográficos modernos para proteger el acceso de usuarios, la confidencialidad de los datos, la autenticidad de las sesiones y la integridad de los registros de auditoría.

---

## 📋 Características y Requisitos Criptográficos

El proyecto integra las operaciones criptográficas fundamentales exigidas en el diseño seguro de aplicaciones:

1. **Registro y Autenticación de Usuarios (`src/auth.py`):**
   * Almacenamiento seguro de credenciales mediante derivación de claves robusta (**PBKDF2** con sales criptográficamente aleatorias y únicas por usuario).
   * Verificación segura resistente a ataques de fuerza bruta y diccionario.
2. **Cifrado y Descifrado Autenticado (`src/crypto_utils.py`):**
   * Protección de confidencialidad e integridad simultánea mediante **AES-GCM** (cifrado autenticado / AEAD).
   * Generación aleatoria y única de *nonces* / IVs en cada operación de cifrado, evitando cualquier reutilización que comprometa la seguridad.
3. **Firma Digital de Tokens (`src/tokens.py`):**
   * Emisión y validación de tokens de sesión/acceso mediante criptografía asimétrica (**RSA**).
   * Rechazo explícito de tokens manipulados, caducados o con firmas inválidas.
4. **Integridad de Registros de Auditoría (`src/audit.py`):**
   * Generación y verificación de etiquetas de autenticación de mensajes (**HMAC**) sobre los eventos críticos del sistema para detectar cualquier alteración o borrado en el historial de logs.
5. **Gestión Segura de Claves y Aleatoriedad (`src/crypto_utils.py`):**
   * Uso exclusivo de fuentes de aleatoriedad criptográficamente seguras (CSPRNG) para claves, sales y *nonces*.
   * Almacenamiento local aislado en el directorio `data/` (excluido del control de versiones para no exponer secretos ni claves privadas).

---

## 🗂️ Estructura del Proyecto

```text
cryptolocker-rooms/
├── .gitignore            # Exclusión de entorno virtual (venv/), datos sensibles (data/) y cachés
├── requirements.txt      # Dependencias exactas para despliegue reproducible
├── README.md             # Documentación técnica y guía de ejecución
├── src/
│   ├── __init__.py
│   ├── crypto_utils.py   # Primitivas criptográficas: PBKDF2, AES-GCM, RSA, sales y nonces
│   ├── auth.py           # Lógica de registro y autenticación de usuarios
│   ├── tokens.py         # Generación, firma digital y verificación de tokens
│   ├── storage.py        # Persistencia en base de datos SQLite
│   ├── audit.py          # Registro de eventos protegido con etiquetas HMAC
│   └── main.py           # Interfaz principal y menú interactivo por consola
├── tests/
│   └── __init__.py       # Batería de pruebas unitarias (positivas y negativas)
├── docs/                 # Memoria técnica y capturas de demostración
└── data/                 # Almacenamiento local de BD y claves (ignorado por Git)
```

---

## 🔄 Flujo de Trabajo y Arquitectura

El flujo operativo de la aplicación separa la lógica de interfaz de las operaciones criptográficas y la persistencia:

```text
[Usuario (main.py)]
       │
       ├──► 1. Registro / Login (auth.py)
       │         └──► Deriva hash con PBKDF2 + Salt (crypto_utils.py) ──► Guarda en SQLite (storage.py)
       │
       ├──► 2. Emisión de Sesión (tokens.py)
       │         └──► Firma payload con clave privada RSA (crypto_utils.py) ──► Verifica con clave pública
       │
       ├──► 3. Protección de Datos (crypto_utils.py)
       │         └──► Genera Nonce único + Cifrado AES-GCM ──► Almacena ciphertext + tag en BD
       │
       └──► 4. Auditoría Continua (audit.py)
                 └──► Calcula HMAC sobre cada evento ──► Registra y valida integridad del log
```

1. **Autenticación:** El usuario se registra o inicia sesión. `auth.py` deriva la contraseña mediante PBKDF2 y valida el resultado contra SQLite (`storage.py`).
2. **Autorización por Token:** Tras autenticarse, `tokens.py` emite un token firmado digitalmente con RSA. Cada acción posterior verifica la validez de dicha firma antes de ejecutarse.
3. **Operaciones Criptográficas:** La información sensible se cifra con AES-GCM utilizando un *nonce* nuevo en cada ejecución. Si el texto cifrado o la etiqueta de autenticación son alterados, el descifrado falla de forma segura y rechaza los datos.
4. **Trazabilidad:** Cada intento de acceso, operación o fallo de verificación queda registrado en `audit.py` con su correspondiente etiqueta HMAC.

---

## ⚙️ Instalación y Ejecución (Entorno Limpio)

Sigue estos pasos para desplegar y ejecutar la aplicación desde un entorno limpio:

### 1. Requisitos previos
* **Python 3.10 o superior** (desarrollado y probado sobre Python 3.13.9).
* **Git** para clonar el repositorio.

### 2. Clonar el repositorio
```bash
git clone [https://github.com/whu-isxinyi/cryptolocker-rooms.git](https://github.com/whu-isxinyi/cryptolocker-rooms.git)
cd cryptolocker-rooms
```

### 3. Crear y activar el entorno virtual (`venv`)
El entorno virtual aísla las dependencias del proyecto y **no forma parte de los archivos entregados** en el repositorio.

**En Windows (PowerShell):**
```powershell
py -m venv venv
venv\Scripts\Activate.ps1
```
*(Si PowerShell bloquea la ejecución de scripts, ejecuta previamente: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`)*

**En Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Instalar dependencias
Con el entorno `(venv)` activo, instala las versiones exactas especificadas en `requirements.txt`:
```bash
pip install -r requirements.txt
```

**Dependencias principales instaladas:**
* `cryptography==50.0.2` (primitivas criptográficas)
* `pytest==9.2.0` (ejecución de pruebas automatizadas)

### 5. Ejecutar la aplicación
```bash
python -m src.main
```

---

## 🧪 Ejecución de Pruebas

Para validar tanto el funcionamiento correcto como las **pruebas negativas** (manipulación de *ciphertext*, modificación de firmas digitales, alteración de HMAC y credenciales incorrectas):

```bash
pytest -v
```

---

## 👥 Autores

* **Integrantes:** Xinyi Hu, Silvia Martínez Estrella
* **Asignatura:** Criptografía y Seguridad Informática — Universidad Carlos III de Madrid (UC3M)