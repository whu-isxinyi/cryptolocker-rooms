"""Rutas del cliente: registro, login, token y taquilla.

Supuestos sobre la capa de servicios (ajusta los nombres a los tuyos):
  usuarios.registrar(nombre, password) -> id_usuario        (ValueError si existe)
  usuarios.autenticar(nombre, password) -> id_usuario       (ValueError si falla)
  tokens_cliente.verificar(token_texto) -> dict con 'jti', 'exp'  (ValueError si no vale)
  taquillas.obtener_asignada(id_usuario) -> dict | None     ('numero', 'sala')
  taquillas.asignar(id_usuario) -> dict
  taquillas.generar_pin(id_usuario) -> str                  (PIN de un solo uso)
"""
from functools import wraps

from flask import flash, redirect, render_template, request, session, url_for

from ...servicios import tokens_cliente, taquillas, usuarios
from . import cliente_bp


def login_requerido(vista):
    @wraps(vista)
    def envoltorio(*a, **kw):
        if "id_usuario" not in session:
            flash("Inicia sesión para continuar.", "error")
            return redirect(url_for("cliente.login"))
        return vista(*a, **kw)
    return envoltorio


@cliente_bp.route("/registro", methods=["GET", "POST"])
def registro():
    if request.method == "POST":
        nombre = request.form.get("nombre", "").strip()
        password = request.form.get("password", "")
        if password != request.form.get("password2", ""):
            flash("Las contraseñas no coinciden.", "error")
        else:
            try:
                usuarios.registrar(nombre, password)
                flash("Cuenta creada. Ya puedes iniciar sesión.", "ok")
                return redirect(url_for("cliente.login"))
            except ValueError as e:
                flash(str(e), "error")
    return render_template("cliente/registro.html")


@cliente_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        try:
            id_usuario = usuarios.autenticar(
                request.form.get("nombre", "").strip(), request.form.get("password", ""))
            session.clear()
            session["id_usuario"] = id_usuario
            session["nombre"] = request.form["nombre"].strip()
            return redirect(url_for("cliente.panel"))
        except ValueError:
            flash("Usuario o contraseña incorrectos.", "error")
    return render_template("cliente/login.html")


@cliente_bp.route("/salir", methods=["POST"])
def salir():
    session.clear()
    return redirect(url_for("cliente.login"))


@cliente_bp.route("/")
@login_requerido
def panel():
    return render_template(
        "cliente/panel.html",
        token=session.get("token"),
        taquilla=taquillas.obtener_asignada(session["id_usuario"]),
        pin=session.pop("pin_nuevo", None),  # se muestra una sola vez
    )


@cliente_bp.route("/token", methods=["POST"])
@login_requerido
def cargar_token():
    try:
        datos = tokens_cliente.verificar(request.form.get("token", "").strip())
        session["token"] = {"jti": datos["jti"], "exp": datos["exp"]}
        flash("Token verificado.", "ok")
    except ValueError as e:
        flash(f"Token no válido: {e}", "error")
    return redirect(url_for("cliente.panel"))


@cliente_bp.route("/taquilla/asignar", methods=["POST"])
@login_requerido
def asignar():
    if not session.get("token"):
        flash("Carga primero tu token.", "error")
    else:
        taquillas.asignar(session["id_usuario"])
    return redirect(url_for("cliente.panel"))


@cliente_bp.route("/taquilla/pin", methods=["POST"])
@login_requerido
def generar_pin():
    session["pin_nuevo"] = taquillas.generar_pin(session["id_usuario"])
    return redirect(url_for("cliente.panel"))
