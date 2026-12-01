import socket
import threading

HOST = "0.0.0.0"
PORT = 9001

store = {}
lock = threading.Lock()


def handle_command(line):
    if not all(32 <= c <= 126 for c in line):
        return b"ERR"

    if line == b"PING":
        return b"PONG"

    if line.startswith(b"ECHO "):
        return line[5:]

    if line.startswith(b"SET "):
        key, sep, value = line[4:].partition(b" ")

        if not sep or not key or not value:
            return b"ERR"

        with lock:
            store[key] = value

        return b"OK"

    if line.startswith(b"GET "):
        key = line[4:]

        if not key or b" " in key:
            return b"ERR"

        with lock:
            return store.get(key, b"NOT_FOUND")

    return b"ERR"


def handle_client(conn):
    with conn:
        buffer = bytearray()

        try:
            while True:
                data = conn.recv(1024)

                if not data:
                    break

                buffer.extend(data)

                while True:
                    pos = buffer.find(b"\n")

                    if pos == -1:
                        break

                    line = bytes(buffer[:pos])
                    del buffer[: pos + 1]

                    if line.endswith(b"\r"):
                        line = line[:-1]

                    response = handle_command(line)
                    conn.sendall(response + b"\n")

        except ConnectionError:
            pass


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen()

        while True:
            conn, _ = server.accept()

            threading.Thread(target=handle_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
