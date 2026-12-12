from scapy.all import rdpcap
from scapy.layers.bluetooth import ATT_Hdr, ATT_Read_By_Type_Response
from scapy.layers.bluetooth4LE import (
    BTLE,
    BTLE_ADV_IND,
    BTLE_CONNECT_REQ,
)

CAPTURE_FILE = "capture-8.pcap"
TARGET = "ENV-MeetingRoom"
LOG_UUID = "6e400001b5a3f393e0a9e50e24dc4179"

READ_BY_TYPE_RESPONSE = 0x09
HANDLE_VALUE_NOTIFICATION = 0x1B

packets = rdpcap(CAPTURE_FILE)

# Find the sensor's mac address
mac_addr = None

for pkt in packets:
    if pkt.haslayer(BTLE_ADV_IND):
        adv = pkt[BTLE_ADV_IND]

        if TARGET.encode() in bytes(adv):
            mac_addr = adv.AdvA
            break

# Find the access address of the connection
access_address = None

for pkt in packets:
    if pkt.haslayer(BTLE_CONNECT_REQ):
        conn = pkt[BTLE_CONNECT_REQ]

        if mac_addr == conn.AdvA:
            access_address = conn.AA

# Find the handle of the Log Data feature
log_handle = None

for pkt in packets:
    if not pkt.haslayer(BTLE):
        continue

    if pkt[BTLE].access_addr != access_address:
        continue

    if not pkt.haslayer(ATT_Hdr):
        continue

    att = pkt[ATT_Hdr]
    if att.opcode != 0x09:
        continue

    response = pkt[ATT_Read_By_Type_Response]
    for characteristic in response.handles:
        value = bytes(characteristic.value)

        if len(value) == 19:
            uuid = value[3:19][::-1].hex()

            if uuid == LOG_UUID:
                log_handle = int.from_bytes(value[1:3], "little")

# Extract correct notifications
fragments = {}

for pkt in packets:
    if not pkt.haslayer(BTLE):
        continue

    if pkt[BTLE].access_addr != access_address:
        continue

    if not pkt.haslayer(ATT_Hdr):
        continue

    att = pkt[ATT_Hdr]

    # Handle Value Notification
    if att.opcode == HANDLE_VALUE_NOTIFICATION:
        notification = bytes(att)

        handle = int.from_bytes(notification[1:3], "little")

        if handle == log_handle:
            value = notification[3:]

            seq = int.from_bytes(value[:2], "little")
            text = value[2:]

            fragments[seq] = text


# Rebuild the log
full_log = b""

for seq in sorted(fragments):
    full_log += fragments[seq]

print(full_log.decode("utf-8", errors="replace"))
