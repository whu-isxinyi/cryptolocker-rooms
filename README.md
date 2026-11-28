# CryptoLocker Rooms

Aplicación web de gestión de taquillas inteligentes desarrollada en Python para la práctica final de **Criptografía y Seguridad Informática (UC3M)**.

El sistema permite a los usuarios registrarse, solicitar una taquilla durante 24 horas y obtener un PIN aleatorio de 8 dígitos de un solo uso que solo el propio usuario puede descifrar desde su panel para abrirla en el terminal físico.

## Decisiones criptográficas principales

* **Autenticación y derivación de claves (`PBKDF2-HMAC-SHA256`):** Las contraseñas no se almacenan en claro. Se guarda una sal aleatoria de 16 bytes junto con el hash derivado mediante 600.000 iteraciones.
* **Cifrado simétrico autenticado (`AES-256-GCM`):** Protege las claves privadas RSA de los usuarios y del administrador en disco/BD. Cada cifrado genera una sal y un *nonce* de 12 bytes nuevos, vinculando además el usuario mediante AAD (`priv:<usuario>`) para evitar trasplantes de registros.
* **Cifrado asimétrico (`RSA-3072` con `OAEP-SHA256`):** Se utiliza tanto para cifrar el PIN de apertura con la clave pública del usuario como para proteger las credenciales en tránsito en los formularios de registro e inicio de sesión (acompañado de un *nonce* de un solo uso).
* **Firma digital (`RSA-3072` con `PSS-SHA256`):** El administrador actúa como autoridad de certificación firmando el par `usuario|clave_publica`. El sistema verifica esta firma antes de emitir cualquier reserva.
* **Auditoría íntegra (`HMAC-SHA256` encadenado):** Cada evento registrado en el log incluye en su cálculo el *tag* de la entrada anterior, permitiendo detectar modificaciones, borrados o reordenaciones en la base de datos.

## Estructura del proyecto

```text
cryptolocker-rooms/
├── requirements.txt
├── README.md
├── src/
│   ├── config.py                    # Rutas de almacenamiento y constantes
│   ├── rutas.py                     # Servidor Flask y endpoints de la API
│   ├── base/
│   │   ├── criptografia.py          # Primitivas: PBKDF2, AES-GCM, RSA-OAEP, RSA-PSS, HMAC
│   │   └── base_datos.py            # Consultas parametrizadas SQLite
│   ├── servicios/
│   │   ├── usuarios.py              # Validación de credenciales, registro y bloqueo por intentos
│   │   ├── taquillas.py             # Reservas, cifrado/descifrado de PIN y control anti-replay
│   │   ├── firmas.py                # Verificación de claves públicas firmadas por el admin
│   │   └── auditoria.py             # Registro y comprobación de la cadena HMAC
│   ├── consola_admin/
│   │   ├── crear_admin.py           # Inicialización del sistema (claves del admin y taquillas)
│   │   ├── firmar_clave.py          # Aprobación y firma de claves públicas pendientes
│   │   └── verificar_auditoria.py   # Comprobación de integridad del historial
│   └── web/
│       ├── usuario/                 # Interfaz de registro, login y panel de cliente
│       └── taquilla/                # Interfaz del terminal físico de apertura
└── tests/
    ├── conftest.py                  # Entorno aislado en directorio temporal para pruebas
    ├── test_criptografia.py         # Pruebas unitarias de primitivas y manipulación de bloques
    ├── test_usuarios.py             # Pruebas de registro, login, bloqueo y AAD
    ├── test_reservas.py             # Pruebas de reservas, firmas, replay y límite por IP
    └── test_auditoria.py            # Pruebas de integridad y alteración del historial HMAC