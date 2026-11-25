import base64
import json
import secrets
import time
import uuid
from pathlib import Path
from flask import Flask, request, jsonify, send_from_directory, session

from src.base.criptografia import generacion_claves, pub_a_bytes, descifrar_rsa

from src.servicios.usuarios import (
    crear_cuenta,
    autenticar,
    DatosInvalidos,
    CredencialesIncorrectas,
    CuentaBloqueada,
)
from src.servicios.taquillas import (
    reservar,
    ver_codigo,
    devolver,
    regenerar_codigo,
    abrir_por_codigo,
    ReservaError,
)

BASE_DIR = Path(__file__).resolve().parents[1]
CARPETA_USUARIO = BASE_DIR / "src" / "web" / "usuario"
CARPETA_TAQUILLA = BASE_DIR / "src" / "web" / "taquilla"

app = Flask(
    __name__,
    static_folder=str(CARPETA_USUARIO),
    static_url_path="/usuario-estaticos",
)
app.secret_key = "cambia-esto-por-una-clave-segura" #Hay que usarla para que nadie manipule el id y asi nadie obtenga la clave privada

# Guarda la clave privada en memoria en el servidor vinculada al id de sesión
CLAVES_EN_MEMORIA = {}


# CANAL SEGURO DEL LOGIN (RSA-OAEP + nonce anti-replay)
# Par RSA efímero: se genera al arrancar el servidor y la privada nunca sale de memoria.
_PRIV_LOGIN, _PUB_LOGIN = generacion_claves()
_PUB_LOGIN_PEM = pub_a_bytes(_PUB_LOGIN).decode("ascii")

# nonce -> instante de caducidad. Se guarda en el SERVIDOR (no en la cookie de
# sesión): una cookie de Flask es firmada pero sin estado, así que un atacante
# podría reenviar la cookie vieja con el nonce aún dentro y el "borrado" no valdría.
NONCES_LOGIN = {}
NONCE_TTL = 120  # segundos


def _limpiar_nonces():
    ahora = time.time()
    for n in [n for n, caduca in NONCES_LOGIN.items() if caduca < ahora]:
        NONCES_LOGIN.pop(n, None)


@app.get("/api/clave-publica")
def api_clave_publica():
    _limpiar_nonces()
    nonce = secrets.token_hex(16)
    NONCES_LOGIN[nonce] = time.time() + NONCE_TTL
    resp = jsonify({"clave_publica": _PUB_LOGIN_PEM, "nonce": nonce})
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _abrir_paquete():
    """Descifra el cuerpo {datos: base64} y consume el nonce.
    Devuelve (dict, None) si todo va bien o (None, mensaje_de_error)."""
    body = request.get_json(silent=True) or {}
    try:
        cifrado = base64.b64decode(body.get("datos") or "", validate=True)
        data = json.loads(descifrar_rsa(_PRIV_LOGIN, cifrado).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError
    except ValueError:  # base64 malo, OAEP inválido, UTF-8 o JSON malformado
        return None, "Petición inválida."

    # Anti-replay: nonce de un solo uso (pop lo borra) y con caducidad
    caduca = NONCES_LOGIN.pop(str(data.get("nonce") or ""), None)
    if caduca is None or caduca < time.time():
        return None, "Petición caducada o repetida. Inténtalo de nuevo."
    return data, None


def _obtener_clave_privada():
    sid = session.get("sid")
    if not sid:
        return None
    return CLAVES_EN_MEMORIA.get(sid)


# VISTAS HTML Y CSS (USUARIO Y TAQUILLA)

@app.get("/")
@app.get("/iniciar_sesion.html")
def raiz():
    return send_from_directory(CARPETA_USUARIO, "iniciar_sesion.html")


@app.get("/registro")
@app.get("/registro.html")
def vista_registro():
    return send_from_directory(CARPETA_USUARIO, "registro.html")


@app.get("/login")
def vista_login():
    return send_from_directory(CARPETA_USUARIO, "iniciar_sesion.html")


@app.get("/panel")
@app.get("/panel.html")
def vista_panel():
    return send_from_directory(CARPETA_USUARIO, "panel.html")


@app.get("/taquilla")
@app.get("/taquilla/<int:numero>")
def vista_taquilla(numero=None):
    return send_from_directory(CARPETA_TAQUILLA, "taquilla.html")


@app.get("/taquilla/estilos.css")
def estilos_taquilla():
    return send_from_directory(CARPETA_TAQUILLA, "estilos.css")


@app.get("/estilos.css")
def estilos_dinamicos():
    # Si la petición viene desde /taquilla, sirve su CSS; si no, el del usuario
    referer = request.headers.get("Referer", "")
    if "/taquilla" in referer:
        return send_from_directory(CARPETA_TAQUILLA, "estilos.css")
    return send_from_directory(CARPETA_USUARIO, "estilos.css")


# API USUARIOS

@app.post("/api/registro")
def api_registro():
    data, error = _abrir_paquete()
    if error:
        return jsonify({"ok": False, "errores": [error]}), 400
    usuario = (data.get("nombre") or "").strip()
    contrasena = data.get("contrasena") or ""
    # "confirmar" se comprueba en el navegador: no viaja, para que el paquete
    # quepa en el límite de RSA-OAEP (318 bytes)

    try:
        crear_cuenta(usuario, contrasena)
        return jsonify({
            "ok": True,
            "mensaje": "Registro correcto, pendiente de aprobación del administrador."
        }), 201
    except DatosInvalidos as e:
        return jsonify({"ok": False, "errores": [str(e)]}), 400


@app.post("/api/login")
def api_login():
    # Solo se acepta el paquete cifrado: sin camino en claro
    data, error = _abrir_paquete()
    if error:
        return jsonify({"ok": False, "mensaje": error}), 400

    usuario = (data.get("nombre") or "").strip()
    contrasena = data.get("contrasena") or ""

    try:
        user_ok, rol, clave_priv = autenticar(usuario, contrasena)
        sid = str(uuid.uuid4())
        session["sid"] = sid
        session["usuario"] = user_ok
        session["rol"] = rol
        CLAVES_EN_MEMORIA[sid] = clave_priv
        return jsonify({"ok": True, "mensaje": "Login correcto."}), 200
    except CuentaBloqueada:
        return jsonify({"ok": False, "mensaje": "Cuenta bloqueada por demasiados intentos fallidos."}), 403
    except CredencialesIncorrectas:
        return jsonify({"ok": False, "mensaje": "Credenciales incorrectas."}), 401


@app.post("/api/logout")
def api_logout():
    sid = session.pop("sid", None)
    if sid:
        CLAVES_EN_MEMORIA.pop(sid, None)
    session.clear()
    return jsonify({"ok": True}), 200


# API TAQUILLAS (PANEL DE USUARIO)

@app.get("/api/mi-taquilla")
def api_mi_taquilla():
    usuario = session.get("usuario")
    clave_priv = _obtener_clave_privada()
    if not usuario or clave_priv is None:
        return jsonify({"ok": False, "error": "Sesión no iniciada o caducada."}), 401

    try:
        taquilla, codigo, usado = ver_codigo(usuario, clave_priv)
        return jsonify({
            "ok": True,
            "usuario": usuario,
            "tiene_taquilla": True,
            "numero": taquilla,
            "placa": "Código usado" if usado else "Activa",
            "codigo_usado": usado,
            "codigo": codigo
        }), 200
    except ReservaError:
        return jsonify({
            "ok": True,
            "usuario": usuario,
            "tiene_taquilla": False
        }), 200


@app.post("/api/pedir-taquilla")
def api_pedir_taquilla():
    usuario = session.get("usuario")
    clave_priv = _obtener_clave_privada()
    if not usuario or clave_priv is None:
        return jsonify({"ok": False, "error": "Sesión no iniciada o caducada."}), 401

    try:
        reservar(usuario)
        taquilla, codigo, usado = ver_codigo(usuario, clave_priv)
        return jsonify({
            "ok": True,
            "numero": taquilla,
            "placa": "Activa",
            "codigo_usado": usado,
            "codigo": codigo,
            "mensaje": "Taquilla asignada y código descifrado."
        }), 200
    except ReservaError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.post("/api/regenerar-codigo")
def api_regenerar_codigo():
    usuario = session.get("usuario")
    clave_priv = _obtener_clave_privada()
    if not usuario or clave_priv is None:
        return jsonify({"ok": False, "error": "Sesión no iniciada o caducada."}), 401

    try:
        regenerar_codigo(usuario)
        taquilla, codigo, usado = ver_codigo(usuario, clave_priv)
        return jsonify({
            "ok": True,
            "numero": taquilla,
            "placa": "Activa",
            "codigo_usado": usado,
            "codigo": codigo,
            "mensaje": "Nuevo código generado y descifrado."
        }), 200
    except ReservaError as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.post("/api/devolver-taquilla")
def api_devolver_taquilla():
    usuario = session.get("usuario")
    if not usuario:
        return jsonify({"ok": False, "error": "Sesión no iniciada."}), 401

    try:
        devolver(usuario)
        return jsonify({"ok": True, "mensaje": "Taquilla devuelta."}), 200
    except ReservaError as e:
        return jsonify({"ok": False, "error": str(e)}), 400


#TAQUILLA

@app.post("/api/abrir-taquilla")
def api_abrir_taquilla():
    data = request.get_json(silent=True) or {}
    codigo = str(data.get("codigo") or "").strip()

    try:
        taquilla_num = abrir_por_codigo(codigo)
        return jsonify({
            "ok": True,
            "taquilla": taquilla_num,
            "mensaje": f"Taquilla #{taquilla_num} abierta correctamente."
        }), 200
    except ReservaError as e:
        return jsonify({"ok": False, "error": str(e)}), 400


if __name__ == "__main__":
    app.run(debug=True, port=5000)