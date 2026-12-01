import asyncio
import hashlib
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.asyncio.server import serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

BASE_DIR = Path(__file__).resolve().parent

cert_file = str(BASE_DIR / "server.cert")
key_file = str(BASE_DIR / "server.key")

PORT = 4433


# HTTP/3 UDP
class H3Protocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.requests = {}

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
            return

        if self.http is not None:
            for h3_event in self.http.handle_event(event):
                self.handle_h3_event(h3_event)

    def handle_h3_event(self, event):
        if isinstance(event, HeadersReceived):
            headers = dict(event.headers)

            method = headers.get(b":method", b"")
            path = headers.get(b":path", b"").split(b"?", 1)[0]

            self.requests[event.stream_id] = [method, path, bytearray()]

            if event.stream_ended:
                self.respond(event.stream_id)

        elif isinstance(event, DataReceived):
            req = self.requests.get(event.stream_id)

            if req is not None:
                req[2].extend(event.data)

            if event.stream_ended:
                self.respond(event.stream_id)

    def respond(self, stream_id):
        method, path, data = self.requests.pop(stream_id)

        status = 200
        body = b""

        if method == b"GET" and path == b"/proto":
            body = b"HTTP/3"

        elif method == b"POST" and path == b"/hash":
            body = hashlib.sha256(data).hexdigest().encode()

        elif method != b"GET" or path != b"/":
            status = 404

        self.http.send_headers(
            stream_id,
            [
                (b":status", str(status).encode()),
                (b"content-type", b"text/plain"),
                (b"content-length", str(len(body)).encode()),
            ],
        )

        self.http.send_data(stream_id, body, end_stream=True)
        self.transmit()


# HTTPS TCP
class Handler(BaseHTTPRequestHandler):
    def send_body(self, body, status=200, alt_svc=False):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))

        if alt_svc:
            self.send_header("Alt-Svc", f'h3=":{PORT}"')

        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]

        if path == "/":
            self.send_body(b"", alt_svc=True)

        elif path == "/proto":
            self.send_body(self.request_version.encode())

        else:
            self.send_body(b"", 404)


def run_https():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)

    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)

    server.serve_forever()


async def main():
    threading.Thread(target=run_https, daemon=True).start()

    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)

    config.load_cert_chain(cert_file, key_file)

    await serve("0.0.0.0", PORT, configuration=config, create_protocol=H3Protocol)

    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
