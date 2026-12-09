# vulnerable_xss_flask.py - VERSION CORREGIDA
# Mitigaciones aplicadas al codigo original:
#   V1 XSS reflejado        -> la entrada se renderiza con una plantilla Jinja2 (autoescape)
#   V2 Sin validacion       -> se limita el largo de la entrada (400 Bad Request si se excede)
#   V3 Sin cabeceras        -> CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy...
#   V4 Servidor de desarrollo -> gunicorn en produccion, debug desactivado
#   V5 Secretos         -> SECRET_KEY desde variable de entorno (Jenkins Credentials)
#   V6 Sin monitoreo        -> metricas de seguridad para Prometheus/Grafana y logs SECURITY
import os
import re
import secrets

from flask import Flask, abort, render_template, request
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)  # secreto inyectado desde Jenkins Credentials
metrics = PrometheusMetrics(app)

MAX_INPUT = 200
SUSPICIOUS = Counter("securedev_suspicious_input_total",
                     "Entradas maliciosas detectadas", ["endpoint", "tipo"])
REJECTED = Counter("securedev_rejected_input_total",
                   "Entradas rechazadas por validacion", ["motivo"])
ATTACK_PATTERNS = {
    "xss_script": re.compile(r"<\s*script", re.I),
    "xss_evento": re.compile(r"\bon\w+\s*=", re.I),          # onerror=, onload=, onclick=...
    "xss_uri": re.compile(r"javascript\s*:", re.I),
    "html_injection": re.compile(r"<\s*(img|svg|iframe|a|body|object|embed)\b", re.I),
}


def detectar(endpoint, valor):
    """Registra (no bloquea) intentos de ataque: el escape ya los neutraliza."""
    for tipo, rx in ATTACK_PATTERNS.items():
        if rx.search(valor):
            SUSPICIOUS.labels(endpoint=endpoint, tipo=tipo).inc()
            app.logger.warning("SECURITY intento %s en /%s desde %s",
                               tipo, endpoint, request.remote_addr)


@app.after_request
def cabeceras_seguridad(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route('/')
def index():
    user_input = request.args.get('input', '')
    if len(user_input) > MAX_INPUT:                      # V2
        REJECTED.labels(motivo="largo_excedido").inc()
        app.logger.warning("SECURITY entrada rechazada por largo (%d) desde %s",
                           len(user_input), request.remote_addr)
        abort(400)
    detectar("index", user_input)                         # V6
    return render_template('index.html', user_input=user_input)   # V1: autoescape


@app.route('/health')
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(debug=False)                                  # V4 (en produccion se usa gunicorn)
