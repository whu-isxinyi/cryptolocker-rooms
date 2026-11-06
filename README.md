# 🔐 CryptoLocker Rooms

**Taquillas inteligentes con tokens de acceso temporales**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-pytest-green)

Práctica final de **Criptografía y Seguridad Informática** · Universidad Carlos III de Madrid

---

## 📑 Índice

1. [¿Qué es CryptoLocker Rooms?](#-qué-es-cryptolocker-rooms)
2. [Equipo](#-equipo)
3. [Cómo funciona](#️-cómo-funciona)
4. [Mecanismos criptográficos](#-mecanismos-criptográficos)
5. [Gestión de claves](#️-gestión-de-claves)
6. [Estructura del repositorio](#-estructura-del-repositorio)
7. [Instalación](#️-instalación)
8. [Ejecución](#-ejecución)
9. [Pruebas](#-pruebas)
10. [Amenazas y mitigaciones](#️-amenazas-y-mitigaciones)
11. [Estado del proyecto](#-estado-del-proyecto)
12. [Flujo de trabajo en equipo](#-flujo-de-trabajo-en-equipo)
13. [Aviso de seguridad](#️-aviso-de-seguridad)

---

## 📌 ¿Qué es CryptoLocker Rooms?

Aplicación para gestionar taquillas (gimnasio, coworking, paquetería, residencia…) donde **la apertura se autoriza con un token temporal firmado digitalmente**, en lugar de llaves o códigos fijos.

- Un **usuario** se registra, inicia sesión y solicita acceso a una taquilla durante un tiempo limitado.
- El **sistema** emite un token firmado (ECDSA) con caducidad y de **un solo uso**.
- La **taquilla** solo se abre si el token es auténtico, no ha caducado, corresponde a esa taquilla y no se ha usado antes.
- Cada evento (emisión, apertura, rechazo) queda registrado **cifrado y encadenado** para detectar manipulaciones.

> Objetivo académico: aplicar criptografía moderna con decisiones de diseño justificadas, usando los mecanismos vistos en las prácticas de la asignatura (hashes y contraseñas, cifrado con Fernet y AES-GCM).

---

## 👥 Equipo

| Integrante | NIA | Correo |
|---|---|---|
| _Nombre y apellidos_ | _NIA_ | _correo@alumnos.uc3m.es_ |
| _Nombre y apellidos_ | _NIA_ | _correo@alumnos.uc3m.es_ |

**Grupo:** _G82_ · **ID de grupo de prácticas:** _rellenar_

---

## ⚙️ Cómo funciona

```mermaid
sequenceDiagram
    participant U as Usuario
    participant S as Sistema
    participant L as Taquilla
    U->>S: 1. Login con usuario y contraseña
    S-->>U: Sesión autenticada tras verificar PBKDF2
    U->>S: 2. Solicita acceso a la taquilla X durante N minutos
    S->>S: Crea payload con jti, sub, locker, iat y exp
    S->>S: Firma el payload con ECDSA P-256
    S-->>U: Token = payload.firma
    U->>L: 3. Presenta el token en la taquilla
    L->>L: Verifica firma, caducidad, taquilla y jti no usado
    L-->>U: Abre o rechaza
    L->>S: 4. Registra evento cifrado con AES-GCM y encadenado con HMAC
```

### Formato del token

```
base64url(payload_json) . base64url(firma_ECDSA)
```

```json
{
  "v": 1,
  "jti": "id aleatorio de 128 bits (hex)",
  "sub": "id del usuario",
  "locker": "id de la taquilla",
  "iat": 1760000000,
  "exp": 1760000300
}
```

Se **firman los bytes exactos del payload codificado** (no se vuelve a serializar el JSON) para evitar ambigüedades.

---

## 🔑 Mecanismos criptográficos

| Requisito del enunciado | Mecanismo | Parámetros | Dónde se usa |
|---|---|---|---|
| **Registro y autenticación** | PBKDF2-HMAC-SHA256 | 600.000 iteraciones, salt aleatorio de 16 B, salida de 32 B, comparación en tiempo constante | Contraseñas de usuarios |
| **Cifrado autenticado (AEAD)** | AES-256-GCM | Clave de 256 bits, nonce aleatorio de 96 bits por mensaje, tag de 128 bits, AAD = tabla + id del registro | Registros y eventos en la base de datos |
| **Cifrado de las claves en disco** | Fernet (AES-128-CBC + HMAC-SHA256) | Clave Fernet derivada de la passphrase maestra con PBKDF2 | Fichero del almacén de claves |
| **Integridad / autenticación de mensajes** | HMAC-SHA256 + tag de AES-GCM | Clave HMAC independiente de 256 bits | Cadena de integridad del log de auditoría |
| **Firma digital** | ECDSA con SHA-256 | Curva SECP256R1 (NIST P-256) | Tokens de acceso temporales |
| **Aleatoriedad** | `os.urandom` / `secrets` | — | Salts, nonces, `jti`, claves |

### ¿Por qué estas decisiones?

- **PBKDF2 y no SHA-256 a secas**: SHA-256 es rápido, y eso es un problema para contraseñas (ataques de diccionario/fuerza bruta). PBKDF2 repite HMAC-SHA256 cientos de miles de veces con un salt único por usuario, y está aprobado por NIST. Se usan 600.000 iteraciones siguiendo la recomendación de OWASP.
- **Salt aleatorio por usuario**: dos usuarios con la misma contraseña tienen hashes distintos y se invalidan las tablas precalculadas.
- **AES-GCM**: cifrado autenticado (AEAD). Cualquier modificación del texto cifrado, del nonce o del AAD hace que el descifrado falle. El AAD vincula cada registro a su contexto, de modo que no se puede copiar un registro a otro sitio.
- **Fernet para el almacén de claves**: combina AES-CBC con HMAC-SHA256 (cifrar y luego autenticar), usa IV aleatorio y no hay que gestionar IV ni padding a mano. Es el cifrado seguro "por defecto" de la librería `cryptography`.
- **Por qué no se usa CBC o ECB a mano**: CBC con IV/clave fijos y ECB (vistos en la Práctica 2) son inseguros: filtran patrones y no autentican.
- **ECDSA P-256**: algoritmo de firma actual y recomendado por el enunciado. La taquilla solo necesita la clave pública, así que puede verificar tokens pero no emitirlos.
- **Mejora futura**: Argon2id (memory-hard) resistiría mejor ataques con GPU que PBKDF2.

---

## 🗝️ Gestión de claves

- **Ningún secreto en el repositorio.** Claves, base de datos y `.env` están en `.gitignore`.
- **Passphrase maestra**: se introduce al arrancar (o con la variable de entorno `CRYPTOLOCKER_MASTER_PASSPHRASE`). **No se guarda nunca.**
- Al crear el sistema se generan, con aleatoriedad criptográfica, **claves independientes**: clave AES-256 de datos, clave HMAC y par de claves ECDSA.
- Todas se guardan en un único fichero cifrado con **Fernet**, cuya clave se deriva de la passphrase maestra con PBKDF2 (salt guardado junto al fichero, no es secreto).
- Si la passphrase es incorrecta o el fichero ha sido modificado, Fernet lo rechaza y **la aplicación no arranca**.
- **Clave privada ECDSA**: nunca se guarda en claro. **Clave pública**: se usa en el verificador de la taquilla.
- **Nonces**: 96 bits generados con `os.urandom` en cada cifrado, nunca constantes ni contadores reiniciables.
- **`jti`** (id de token): 128 bits aleatorios, almacenados con restricción `UNIQUE` para impedir reutilización.

---

## 📁 Estructura del repositorio

```
cryptolocker-rooms/
├── README.md
├── requirements.txt
├── pytest.ini
├── .gitignore
├── src/
│   ├── main.py                 # Menú de la aplicación (CLI)
│   ├── demo.py                 # Demostración guiada para la defensa
│   ├── config.py               # Parámetros (iteraciones, duración del token…)
│   ├── crypto/                 # SOLO operaciones criptográficas
│   │   ├── passwords.py        # PBKDF2: hash y verificación
│   │   ├── kdf.py              # PBKDF2: derivar clave de la passphrase
│   │   ├── aead.py             # AES-256-GCM
│   │   ├── signing.py          # ECDSA P-256
│   │   ├── mac.py              # HMAC-SHA256
│   │   └── keystore.py         # Almacén de claves protegido con Fernet
│   ├── services/               # Lógica de aplicación
│   │   ├── user_service.py     # Registro, login, bloqueo por intentos
│   │   ├── token_service.py    # Emisión y validación de tokens
│   │   ├── locker_service.py   # Taquillas y apertura
│   │   └── audit_log.py        # Log cifrado y encadenado
│   └── storage/
│       └── database.py         # SQLite
├── tests/                      # Pruebas positivas y negativas
├── docs/img/                   # Capturas para la memoria
└── data/                       # Generado en ejecución (ignorado por git)
```

**Principio de diseño:** `crypto/` no sabe nada de usuarios ni taquillas, y `services/` no llama directamente a las librerías criptográficas. Así se cumple la separación entre lógica de aplicación y operaciones criptográficas que pide el enunciado.

---

## 🛠️ Instalación

**Requisitos:** Python 3.10 o superior y Git.

### 1. Clonar el repositorio

```bash
git clone <URL_DEL_REPOSITORIO>
cd cryptolocker-rooms
```

### 2. Crear y activar el entorno virtual

**Windows (PowerShell)**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

> Si PowerShell bloquea el script: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

**Linux / macOS**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Instalar dependencias

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Dependencias

| Librería | Uso |
|---|---|
| `cryptography` | PBKDF2, AES-GCM, Fernet, HMAC, ECDSA |
| `pytest` | Pruebas |

> Las versiones exactas están fijadas en `requirements.txt` (generado con `pip freeze` desde un entorno limpio).

---

## 🚀 Ejecución

```bash
python -m src.main
```

Al iniciar, la aplicación pide la **passphrase maestra** (la primera vez crea el almacén de claves).

Demostración automática (registro, token, apertura, replay rechazado, firma manipulada rechazada…):

```bash
python -m src.demo
```

---

## 🧪 Pruebas

```bash
python -m pytest -v
```

**Pruebas positivas**

- Registro y login correctos
- Cifrar y descifrar un registro (AES-GCM)
- Firmar y verificar un token válido
- Apertura de taquilla con token válido
- Cadena del log íntegra
- Almacén de claves: se abre con la passphrase correcta

**Pruebas negativas**

- Contraseña incorrecta y bloqueo tras varios intentos
- Hash de contraseña corrupto → login rechazado sin error
- Ciphertext, nonce o tag de AES-GCM modificado → descifrado rechazado
- AAD distinta (registro movido de contexto) → rechazado
- Token con payload modificado o firma alterada → rechazado
- Token caducado → rechazado
- Token de otra taquilla → rechazado
- **Replay**: reutilizar un token ya usado → rechazado
- Entrada del log eliminada o alterada → cadena HMAC rota y detectada
- Passphrase maestra incorrecta o almacén de claves modificado → no arranca

---

## 🛡️ Amenazas y mitigaciones

| Ataque | Descripción | Mitigación |
|---|---|---|
| **Replay de token** | Reutilizar un token capturado | `jti` único marcado como usado + caducidad corta |
| **Manipulación de token** | Cambiar taquilla, usuario o expiración | La firma ECDSA se invalida con cualquier cambio |
| **Ataque de diccionario / fuerza bruta** | Probar contraseñas masivamente | PBKDF2 con 600.000 iteraciones y salt único + bloqueo temporal tras intentos fallidos |
| **Robo de la base de datos** | Obtener hashes y registros | Hashes con salt; registros cifrados con AES-256-GCM |
| **Manipulación del log** | Borrar o editar eventos | AEAD por registro + cadena HMAC que enlaza cada entrada con la anterior |
| **Reutilización de nonce** | Rompe la seguridad de GCM | Nonce aleatorio de 96 bits por cifrado |
| **Fuga de claves** | Clave privada en el repo o en claro | Almacén cifrado con Fernet, passphrase no almacenada, `.gitignore` |

---

## ✅ Estado del proyecto

- [x] Estructura del repositorio y entorno
- [ ] `crypto/passwords.py` (PBKDF2)
- [ ] `crypto/kdf.py` y `crypto/keystore.py` (Fernet)
- [ ] `crypto/aead.py` (AES-256-GCM)
- [ ] `crypto/signing.py` (ECDSA P-256)
- [ ] `crypto/mac.py` (HMAC-SHA256)
- [ ] Registro y login de usuarios
- [ ] Emisión y validación de tokens
- [ ] Apertura de taquillas y anti-replay
- [ ] Log de auditoría cifrado y encadenado
- [ ] Menú CLI (`main.py`) y `demo.py`
- [ ] Pruebas positivas y negativas
- [ ] Capturas de pantalla para la memoria
- [ ] Memoria (máx. 13 páginas, fuente 11, interlineado simple)

---

## 🤝 Flujo de trabajo en equipo

- Rama principal: `main` (siempre ejecutable).
- Cada tarea en su rama: `feature/aead`, `feature/tokens`, `fix/login`…
- Commits pequeños y descriptivos: `feat: añade firma ECDSA de tokens`, `test: replay rechazado`.
- Antes de hacer *push*: `python -m pytest -v` en verde.
- Cada integrante debe **entender y poder explicar todo el código**: la defensa incluye preguntas individuales.

---

## ⚠️ Aviso de seguridad

Proyecto **académico**. No incluye secretos, claves privadas ni datos personales reales. Todos los usuarios y taquillas de la demostración son ficticios.