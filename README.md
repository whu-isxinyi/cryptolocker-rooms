# CryptoLocker Rooms: Taquillas Inteligentes con Tokens de Acceso Temporales

**Asignatura:** Criptografía y Seguridad Informática — UC3M
**Lenguaje:** Python 3.10+

---

## 📌 Propósito del Sistema

**CryptoLocker Rooms** es una aplicación para la gestión y apertura segura de taquillas inteligentes mediante **tokens de acceso temporales firmados digitalmente**.

### Mecanismos Criptográficos Integrados:
1. **Registro y Autenticación:** Almacenamiento seguro de contraseñas usando **Argon2id** con salt aleatorio.
2. **Tokens Temporales Firmados (Firma Digital):** Firma de tokens con **ECDSA** (curva SECP256R1 / NIST P-256).
3. **Cifrado Autenticado (AEAD):** Cifrado de registros y datos con **AES-256-GCM** gestionando Nonces de 96 bits de un solo uso.
4. **Integridad:** Garantía de integridad mediante **HMAC-SHA256** / **AEAD Tag**.

---

## 🛠️ Requisitos e Instalación

1. **Crear y activar un entorno virtual:**
   python -m venv venv
   .\venv\Scripts\Activate.ps1

2. **Instalar dependencias:**
   python -m pip install --upgrade pip
   pip install -r requirements.txt

---

## 🚀 Ejecución de la Aplicación

python -m src.main

---

## 🧪 Pruebas de Seguridad

pytest -v
