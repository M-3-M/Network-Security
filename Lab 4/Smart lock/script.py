import socketserver
import zlib

HOST = "0.0.0.0"
PORT = 9101

OPCODE = "01"
COUNTER = "6d01"
CHALLANGE = "dc44bc02"
CIPHER_FRAME = "845ddd5586aa7ba8e2281d"

max_counter = "7401"

key = None


def build_plaintext(opcode: bytes, counter: bytes, challenge: bytes):
    data = opcode + counter + challenge
    crc = (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "little")

    return data + crc


def xor(a: bytes, b: bytes):
    return bytes(x ^ y for x, y in zip(a, b))


def key_decript():
    global key

    opcode = bytes.fromhex(OPCODE)
    counter = bytes.fromhex(COUNTER)
    challenge = bytes.fromhex(CHALLANGE)
    cipher_frame = bytes.fromhex(CIPHER_FRAME)

    counter = (int.from_bytes(counter, "little") + 1).to_bytes(2, "little")
    plaintext = build_plaintext(opcode, counter, challenge)

    key = xor(plaintext, cipher_frame)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        global max_counter

        line = self.rfile.readline().decode().strip()
        print(line)
        if not line.startswith("NOTIFY"):
            return
        _, _handle, challenge_hex = line.split()
        challenge = bytes.fromhex(challenge_hex)
        opcode = bytes.fromhex("00")

        max_counter = (
            int.from_bytes(bytes.fromhex(max_counter), "little") + 1
        ).to_bytes(2, "little")

        frame = build_plaintext(opcode, max_counter, challenge)

        cript_frame = xor(frame, key)

        max_counter = max_counter.hex()
        resp = f"WRITE 0x0025 {cript_frame.hex()}\n"
        print(resp.strip())
        self.wfile.write(resp.encode())


def main():
    key_decript()

    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer((HOST, PORT), Handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
