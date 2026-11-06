# 🔐 CryptoLocker Rooms

**Taquillas inteligentes con tokens de acceso temporales**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-pytest-green)
![Crypto](https://img.shields.io/badge/crypto-Argon2id%20%7C%20ECDSA%20P--256%20%7C%20AES--256--GCM-orange)

Práctica final de **Criptografía y Seguridad Informática** · Universidad Carlos III de Madrid

---

## 📑 Índice

1. [¿Qué es CryptoLocker Rooms?](#-qué-es-cryptolocker-rooms)
2. [Equipo](#-equipo)
3. [Cómo funciona](#-cómo-funciona)
4. [Mecanismos criptográficos](#-mecanismos-criptográficos)
5. [Gestión de claves](#-gestión-de-claves)
6. [Estructura del repositorio](#-estructura-del-repositorio)
7. [Instalación](#-instalación)
8. [Ejecución](#-ejecución)
9. [Pruebas](#-pruebas)
10. [Amenazas y mitigaciones](#-amenazas-y-mitigaciones)
11. [Estado del proyecto](#-estado-del-proyecto)
12. [Flujo de trabajo en equipo](#-flujo-de-trabajo-en-equipo)
13. [Aviso de seguridad](#-aviso-de-seguridad)

---

## 📌 ¿Qué es CryptoLocker Rooms?

Aplicación para gestionar taquillas (de gimnasio, coworking, paquetería, residencia…) donde **la apertura se autoriza con un token temporal firmado digitalmente**, en lugar de llaves o códigos fijos.

- Un **usuario** se registra, inicia sesión y solicita acceso a una taquilla durante un tiempo limitado.
- El **sistema** emite un token firmado (ECDSA) con caducidad y de **un solo uso**.
- La **taquilla** solo se abre si el token es auténtico, no ha caducado, corresponde a esa taquilla y no se ha usado antes.
- Cada evento (emisión, apertura, rechazo) queda registrado **cifrado y encadenado** para detectar manipulaciones.

> El objetivo académico es aplicar criptografía moderna con decisiones de diseño justificadas: autenticación, cifrado autenticado, integridad, firma digital y gestión segura de claves/nonces.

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
    S-->>U: Sesión autenticada tras verificar Argon2id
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

Payload:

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

Se **firman los bytes exactos del payload codificado** (no se re-serializa el JSON), para evitar problemas de canonicalización.

---

## 🔑 Mecanismos criptográficos

| Requisito del enunciado | Mecanismo | Parámetros | Dónde se usa |
|---|---|---|---|
| **Registro y autenticación** | Argon2id | t=3, m=64 MiB, p=4, salt 16 B aleatorio, hash 32 B | Contraseñas de usuarios |
| **Cifrado autenticado (AEAD)** | AES-256-GCM | Clave 256 bit, nonce 96 bit aleatorio (CSPRNG), tag 128 bit, AAD = tabla + id de registro | Registros y eventos en BD |
| **Integridad / autenticación de mensajes** | AEAD (tag GCM) + HMAC-SHA256 | Clave HMAC de 256 bit, subclave independiente | Cadena de hashes del log de auditoría |
| **Firma digital** | ECDSA con SHA-256 | Curva SECP256R1 (NIST P-256) | Tokens de acceso temporales |
| **Derivación de claves** | scrypt + HKDF-SHA256 | scrypt n=2^15, r=8, p=1; HKDF con etiquetas distintas por uso | Claves de cifrado, HMAC y protección de la clave privada |
| **Aleatoriedad** | `os.urandom` / `secrets` | — | Salts, nonces, `jti`, claves |

**Por qué estas decisiones**

- **Argon2id**: ganador de la Password Hashing Competition, resistente a GPU/ASIC (memory-hard) y a ataques de canal lateral.
- **AES-256-GCM**: cifrado autenticado estándar. Con nonces aleatorios de 96 bits y una clave por volumen de datos pequeño, el riesgo de colisión es despreciable; además se vincula cada registro a su contexto mediante AAD.
- **ECDSA P-256**: algoritmo actual, claves cortas, ampliamente soportado, y la firma permite que la taquilla verifique tokens sin poder emitirlos.
- **HKDF con etiquetas distintas**: una misma clave maestra nunca se reutiliza directamente para dos fines diferentes.

---

## 🗝️ Gestión de claves

- **Ningún secreto en el repositorio.** Claves, base de datos y `.env` están en `.gitignore`.
- **Passphrase maestra**: se introduce al arrancar (o por variable de entorno `CRYPTOLOCKER_MASTER_PASSPHRASE`). **No se guarda nunca.**
- De la passphrase se deriva (scrypt + sal almacenada) una clave maestra, y de ella (HKDF) las subclaves: `k_aead`, `k_hmac`, `k_priv`.
- **Clave privada ECDSA**: se genera una vez, se serializa y se guarda **cifrada con AES-256-GCM** usando `k_priv`, con permisos restrictivos (`0600` en Linux/macOS).
- **Clave pública**: se carga en el módulo verificador de la taquilla.
- **Nonces**: 96 bits generados con CSPRNG en cada cifrado. Nunca constantes ni contadores reiniciables.
- **`jti`** (id de token): 128 bits aleatorios, almacenado como `UNIQUE` para impedir reutilización.

---

## 📁 Estructura del repositorio

```
cryptolocker-rooms/
├── README.md
├── requirements.txt
├── pytest.ini
├── .gitignore
├── src/
│   ├── __init__.py
│   ├── main.py                 # Menú de la aplicación (CLI)
│   ├── demo.py                 # Demostración guiada para la defensa
│   ├── config.py               # Constantes y parámetros (duración token, Argon2…)
│   ├── crypto/                 # SOLO operaciones criptográficas
│   │   ├── passwords.py        # Argon2id: hash y verificación
│   │   ├── kdf.py              # scrypt + HKDF
│   │   ├── aead.py             # AES-256-GCM cifrar/descifrar
│   │   ├── signing.py          # ECDSA P-256: firmar y verificar
│   │   ├── mac.py              # HMAC-SHA256
│   │   └── keystore.py         # Generación y almacenamiento protegido de claves
│   ├── services/               # Lógica de aplicación
│   │   ├── user_service.py     # Registro, login, bloqueo por intentos
│   │   ├── token_service.py    # Emisión y validación de tokens
│   │   ├── locker_service.py   # Taquillas y apertura
│   │   └── audit_log.py        # Log cifrado y encadenado
│   └── storage/
│       └── database.py         # SQLite
├── tests/
│   ├── test_passwords.py
│   ├── test_aead.py
│   ├── test_signing.py
│   ├── test_tokens.py
│   ├── test_audit_log.py
│   └── test_negative.py        # Ataques y entradas manipuladas
├── docs/
│   └── img/                    # Capturas para la memoria
└── data/                       # Generado en ejecución (ignorado por git)
```

**Principio de diseño:** `crypto/` no sabe nada de usuarios ni taquillas, y `services/` no llama directamente a librerías criptográficas. Esto cumple la "separación razonable entre lógica de aplicación y operaciones criptográficas" que pide el enunciado.

---

## 🛠️ Instalación

**Requisitos:** Python 3.10 o superior y Git.

### 1. Clonar el repositorio

```bash
git clone <URL_DEL_REPOSITORIO>
cd cryptolocker-rooms
```

### 2. Crear y activar un entorno virtual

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

### Dependencias criptográficas

| Librería | Uso |
|---|---|
| `cryptography` | AES-GCM, ECDSA, HMAC, HKDF, scrypt |
| `argon2-cffi` | Hash de contraseñas con Argon2id |
| `pytest` | Pruebas |

> Las versiones exactas están fijadas en `requirements.txt` (generado con `pip freeze` desde un entorno limpio).

---

## 🚀 Ejecución

```bash
python -m src.main
```

Al iniciar, la aplicación pide la **passphrase maestra** (la primera vez, crea el almacén de claves).

Para una demostración completa y automática (registro, token, apertura, replay rechazado, firma manipulada rechazada…):

```bash
python -m src.demo
```

---

## 🧪 Pruebas

```bash
pytest -v
```

**Pruebas positivas**

- Registro y login correctos
- Cifrar y descifrar un registro (round-trip)
- Firmar y verificar un token válido
- Apertura de taquilla con token válido
- Verificación de la cadena del log íntegra

**Pruebas negativas**

- Contraseña incorrecta y bloqueo tras varios intentos
- Ciphertext, nonce o tag de AES-GCM modificado → descifrado rechazado
- AAD distinta (registro movido a otro contexto) → rechazado
- Token con payload modificado o firma alterada → rechazado
- Token caducado → rechazado
- Token de otra taquilla → rechazado
- **Replay**: reutilizar un token ya usado → rechazado
- Entrada de log eliminada o alterada → cadena HMAC rota y detectada
- Passphrase maestra incorrecta → no se puede abrir el almacén de claves

---

## 🛡️ Amenazas y mitigaciones

| Ataque | Descripción | Mitigación |
|---|---|---|
| **Replay de token** | Reutilizar un token capturado | `jti` único, marcado como usado de forma atómica + caducidad corta |
| **Manipulación de token** | Cambiar taquilla, usuario o expiración | Firma ECDSA sobre el payload: cualquier cambio invalida la firma |
| **Fuerza bruta de contraseñas** | Probar credenciales masivamente | Argon2id (coste en memoria y tiempo) + bloqueo temporal tras intentos fallidos |
| **Robo de la base de datos** | Obtener hashes y registros | Hashes con salt único; registros cifrados con AES-256-GCM |
| **Manipulación del log** | Borrar o editar eventos | AEAD por registro + cadena HMAC que enlaza cada entrada con la anterior |
| **Reutilización de nonce** | Romper la seguridad de GCM | Nonce aleatorio de 96 bits por cifrado, nunca fijo |
| **Fuga de claves** | Clave privada en el repo o en claro | Clave privada cifrada en disco, passphrase no almacenada, `.gitignore` |

---

## ✅ Estado del proyecto

- [ ] Estructura del repositorio y entorno
- [ ] `crypto/passwords.py` (Argon2id)
- [ ] `crypto/kdf.py` y `crypto/keystore.py`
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
- Commits pequeños y descriptivos: `feat: añade firma ECDSA de tokens`, `test: replay rechazado`, `docs: actualiza README`.
- Antes de hacer *push*: `pytest -v` en verde.
- Revisión cruzada: cada integrante debe **entender y poder explicar todo el código**, ya que la defensa incluye preguntas individuales.

---

## ⚠️ Aviso de seguridad

Proyecto **académico**. No incluye secretos, claves privadas ni datos personales reales. Todos los usuarios y taquillas de la demostración son ficticios.