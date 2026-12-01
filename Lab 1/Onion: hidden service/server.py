import sys
import threading

from flask import Flask, request

VPN_IP = sys.argv[1]

onion = Flask("onion")
vpn_ip = Flask("vpn_ip")

token = ""


@onion.route("/", methods=["GET"])
def index():
    return "", 200


@onion.route("/claim", methods=["POST"])
def post_claim():
    global token

    data = request.get_data(as_text=True)

    token = data

    return "", 200


@vpn_ip.route("/claim", methods=["GET"])
def get_claim():
    return token, 200, {"Content-Type": "text/plain"}


def main():
    threading.Thread(
        target=onion.run,
        kwargs={
            "host": "127.0.0.1",
            "port": 8080,
            "threaded": True,
        },
        daemon=True,
    ).start()

    vpn_ip.run(
        host=VPN_IP,
        port=8090,
        threaded=True,
    )


if __name__ == "__main__":
    main()
