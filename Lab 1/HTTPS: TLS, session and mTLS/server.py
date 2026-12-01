import secrets
import ssl
import threading
from pathlib import Path

from flask import Flask, jsonify, make_response, request

app = Flask(__name__)
mtls_app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent

PASSWORD = "netsec"
SESSIONS = {}
lock = threading.Lock()

cert_file = str(BASE_DIR / "server.cert")
key_file = str(BASE_DIR / "server.key")
ca_file = str(BASE_DIR / "ca.crt")


@app.route("/", methods=["GET"])
def index():
    return jsonify(), 200


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify(), 400

    user = data.get("user")
    password = data.get("password")

    if not isinstance(user, str) or not isinstance(password, str):
        return jsonify(), 400

    if password != PASSWORD:
        return jsonify(), 401

    session_id = secrets.token_urlsafe(32)

    with lock:
        SESSIONS[session_id] = user

    response = make_response(jsonify(user=user), 200)
    response.set_cookie("session", session_id, secure=True, httponly=True)

    return response


@app.route("/me", methods=["GET"])
def me():
    session_id = request.cookies.get("session")

    with lock:
        user = SESSIONS.get(session_id)

    if user is None:
        return jsonify(), 401

    return jsonify(user=user), 200


@mtls_app.route("/whoami", methods=["GET"])
def whoami():
    sock = request.environ.get("werkzeug.socket")
    cert = sock.getpeercert() if sock else None

    if not cert:
        return "", 401

    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value, 200, {"Content-Type": "text/plain"}

    return "", 401


def main():
    ctx_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx_tls.load_cert_chain(cert_file, key_file)

    ctx_mtls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx_mtls.load_cert_chain(cert_file, key_file)
    ctx_mtls.verify_mode = ssl.CERT_REQUIRED
    ctx_mtls.load_verify_locations(ca_file)

    threading.Thread(
        target=app.run,
        kwargs={
            "host": "0.0.0.0",
            "port": 8443,
            "ssl_context": ctx_tls,
            "threaded": True,
        },
    ).start()

    mtls_app.run(host="0.0.0.0", port=8444, ssl_context=ctx_mtls, threaded=True)


if __name__ == "__main__":
    main()
