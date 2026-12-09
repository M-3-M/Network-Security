import re

from scapy.all import *

TCP_SYN = 0x02
TCP_ACK = 0x10

PCAP_FILE = "capture-8.pcap"

packets = rdpcap(PCAP_FILE)

# 1. Find the packet containing the admin POST request
admin = None

for p in packets:
    if TCP in p and Raw in p and b"POST /admin/login" in bytes(p[Raw].load):
        admin = p
        break

# 2. Retrieve the connection details
t = admin[TCP]
flow = (admin[IP].src, admin[IP].dst, t.sport, t.dport)

# 3. Find the initial SYN packet of the connection
syn = None

for p in packets:
    if TCP in p and IP in p:
        t = p[TCP]
        key = (p[IP].src, p[IP].dst, t.sport, t.dport)

        if key == flow and t.flags & TCP_SYN and not t.flags & TCP_ACK:
            syn = p
            break


# 4. Extract the TCP fingerprint parameters
def fingerprint(p):
    t = p[TCP]
    options = tuple(
        (name, None if name == "Timestamp" else value) for name, value in t.options
    )

    return (p[IP].ttl, t.window, options)


signature = fingerprint(syn)

# 5. Find all connections with the same fingerprint
matching = set()

for p in packets:
    if TCP in p and IP in p:
        t = p[TCP]

        if t.flags & 2 and not t.flags & 16 and fingerprint(p) == signature:
            matching.add((p[IP].src, p[IP].dst, t.sport, t.dport))

# 6. Find the X-Trace headers in the identified connections
pieces = {}

for p in packets:
    if TCP in p and Raw in p and IP in p:
        t = p[TCP]
        key = (p[IP].src, p[IP].dst, t.sport, t.dport)

        if key in matching:
            traces = re.findall(
                rb"X-Trace:\s*([1-8])-([0-9a-f]{6})", bytes(p[Raw].load), re.IGNORECASE
            )

            for n, value in traces:
                n = int(n)
                value = value.decode().lower()
                pieces.setdefault(n, set()).add(value)

# 7. Sort the fragments and reconstruct the flag
token = ""

for i in range(1, 9):
    token += next(iter(pieces[i]))

print("FLAG: netsec{" + token + "}")
