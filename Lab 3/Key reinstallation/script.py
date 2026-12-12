from scapy.all import EAPOL, Dot11, Dot11CCMP, rdpcap

CAPTURE_FILE = "capture-8.pcap"
DEVICE_ADDRESS = "a4:83:e7:06:57:69"

packets = rdpcap(CAPTURE_FILE)

filtered_packets = []

for pkt in packets:
    if pkt.haslayer(Dot11):
        da = pkt[Dot11].addr1
        sa = pkt[Dot11].addr3 if pkt[Dot11].FCfield & 0x02 else pkt[Dot11].addr2

        if da == DEVICE_ADDRESS or sa == DEVICE_ADDRESS:
            filtered_packets.append(pkt)

eapol_positions = []

# Find the positions of all EAPOL packets
for i, pkt in enumerate(filtered_packets):
    if pkt.haslayer(EAPOL):
        eapol_positions.append(i)

# Identify the boundaries of the first and second handshakes
first_eapol = eapol_positions[0]
second_eapol = eapol_positions[4]


def get_ccmp_pn(pkt):
    ccmp = pkt[Dot11CCMP]

    return (
        (ccmp.PN5 << 40)
        | (ccmp.PN4 << 32)
        | (ccmp.PN3 << 24)
        | (ccmp.PN2 << 16)
        | (ccmp.PN1 << 8)
        | ccmp.PN0
    )


packets_1 = {}

# Extract data packets captured between the two handshakes
for pkt in filtered_packets[first_eapol + 1 : second_eapol]:
    if pkt.haslayer(Dot11) and not pkt.haslayer(EAPOL) and pkt.haslayer(Dot11CCMP):
        pn = get_ccmp_pn(pkt)
        packets_1.setdefault(pn, []).append(pkt)

# Extract data packets captured after the second handshake
packets_2 = {}

for pkt in filtered_packets[second_eapol + 1 :]:
    if pkt.haslayer(Dot11) and not pkt.haslayer(EAPOL) and pkt.haslayer(Dot11CCMP):
        pn = get_ccmp_pn(pkt)
        packets_2.setdefault(pn, []).append(pkt)


def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


with open("expense-form.txt", "rb") as f:
    known_plaintext = f.read()

# Find Packet Numbers shared by both packet groups
common_pns = set(packets_1) & set(packets_2)

for pn in sorted(common_pns):
    for pkt1 in packets_1[pn]:
        for pkt2 in packets_2[pn]:
            # Extract the encrypted payloads, excluding the 8-byte CCMP MIC
            ciphertext1 = bytes(pkt1[Dot11CCMP].data)[:-8]
            ciphertext2 = bytes(pkt2[Dot11CCMP].data)[:-8]

            if ciphertext1 == ciphertext2:
                continue

            # XOR the two ciphertexts to obtain the XOR of their plaintexts
            xor_result = xor_bytes(ciphertext1, ciphertext2)

            # Try different starting positions in the XOR result
            for pos in range(len(xor_result)):
                size = min(len(xor_result) - pos, len(known_plaintext))

                if size < 20:
                    continue

                # XOR with the known plaintext to recover the other plaintext
                candidate = xor_bytes(
                    xor_result[pos : pos + size],
                    known_plaintext[:size],
                )

                # Check whether the recovered plaintext contains the flag prefix
                if b"netsec" in candidate:
                    print(candidate.decode("utf-8", errors="replace"))
                    raise SystemExit
