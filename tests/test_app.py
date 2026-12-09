"""Pruebas funcionales + pruebas de seguridad para vulnerable_xss_flask.py.
Con el codigo original las pruebas de seguridad FALLAN (resultado esperado y documentado).
Con el codigo corregido TODAS pasan."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vulnerable_xss_flask import app  # noqa: E402

client = app.test_client()


# ---------- Funcionales ----------
def test_index_responde():
    assert client.get("/").status_code == 200


def test_muestra_la_entrada_normal():
    r = client.get("/?input=Hola SecureDev")
    assert r.status_code == 200
    assert b"Hola SecureDev" in r.data


# ---------- Seguridad ----------
def test_sec_xss_script_escapado():
    r = client.get("/?input=<script>alert('XSS')</script>")
    assert b"<script>" not in r.data, "XSS reflejado: la etiqueta <script> no fue escapada"


def test_sec_xss_evento_escapado():
    r = client.get("/?input=<img src=x onerror=alert(1)>")
    assert b"<img" not in r.data, "XSS reflejado: la etiqueta <img onerror> no fue escapada"


def test_sec_xss_svg_escapado():
    r = client.get("/?input=<svg onload=alert(document.cookie)>")
    assert b"<svg" not in r.data, "XSS reflejado: la etiqueta <svg onload> no fue escapada"


def test_sec_entrada_demasiado_larga_rechazada():
    r = client.get("/?input=" + "A" * 5000)
    assert r.status_code == 400, "No hay validacion del largo de la entrada"


def test_sec_cabeceras_seguridad():
    r = client.get("/")
    for h in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"):
        assert h in r.headers, f"Falta la cabecera de seguridad {h}"


def test_sec_debug_desactivado():
    assert app.debug is False
