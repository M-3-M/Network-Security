import re

from ja4plus import Processor
from scapy.all import *

PCAP_FILE = "capture-8.pcap"

packets = rdpcap(PCAP_FILE)

# Find the packet containing syncbridge.example
c2_packet = None

for p in packets:
    if TCP in p and Raw in p and b"syncbridge.example" in bytes(p[Raw].load):
        c2_packet = p
        break

# Exctract ja4
processor = Processor()
for result in processor.process_packet(c2_packet):
    c2_packet_type = result.type
    c2_packet_fingerprint = result.fingerprint


# Exctract packets with same ja4 of c2_packet
p_list = []

for p in packets:
    for result in processor.process_packet(p):
        if (
            TCP in p
            and result.type == c2_packet_type
            and result.fingerprint == c2_packet_fingerprint
        ):
            p_list.append(p)

# SNI
sni_labels = []

for p in p_list:
    payload = bytes(p[Raw].load)

    # Cerca il nome host nel payload
    match = re.search(rb"([0-9a-f]{6})\.[a-z0-9-]+\.(?:example|test)", payload)

    if match:
        label = match.group(1).decode()
        sni_labels.append(label)

# Concatenate labels
flag = "netsec{" + "".join(sni_labels) + "}"

print("\nFlag:", flag)
