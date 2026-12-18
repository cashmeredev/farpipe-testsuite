"""Packet encoding and decoding. See SPEC.org sections 2 and 3."""

import struct
from dataclasses import dataclass

VERSION = 1
HEADER_LEN = 16
ACK_BODY_LEN = 20
BASE_PAYLOAD = 1200
MAX_PAYLOAD = 1456

SYN, SYNACK, DATA, ACK, PROBE, PROBE_ACK = 1, 2, 3, 4, 5, 6
TYPE_NAMES = {SYN: "SYN", SYNACK: "SYNACK", DATA: "DATA", ACK: "ACK", PROBE: "PROBE", PROBE_ACK: "PROBE_ACK"}

FLAG_FIN = 1
FLAG_LIMITED = 2

_HEADER = struct.Struct("!BBBBIII")
_ACK_BODY = struct.Struct("!IIIIHH")


def header(ptype, conn_id, flags=0, seq=0, txn=0, version=VERSION, reserved=0):
    return _HEADER.pack(version, ptype, flags, reserved, conn_id, seq, txn)


def syn(conn_id, **fields):
    return header(SYN, conn_id, **fields)


def synack(conn_id, **fields):
    return header(SYNACK, conn_id, **fields)


def data(conn_id, seq, txn, payload=b"", flags=0):
    return header(DATA, conn_id, flags=flags, seq=seq, txn=txn) + payload


def ack(conn_id, cum, limit, txn, ack_delay=0, received=()):
    """Build an ACK. `received` lists the seqs above cum that have arrived; they go in the bitmap."""
    nbits = 0
    for seq in received:
        nbits = max(nbits, seq - cum)  # bit i stands for seq cum + 1 + i
    nbits = (nbits + 7) & ~7
    bitmap = bytearray(nbits // 8)
    for seq in received:
        bit = seq - cum - 1
        bitmap[bit // 8] |= 0x80 >> (bit % 8)
    return header(ACK, conn_id) + _ACK_BODY.pack(cum, limit, txn, ack_delay, nbits, 0) + bytes(bitmap)


@dataclass
class Packet:
    raw: bytes
    version: int
    type: int
    flags: int
    reserved: int
    conn_id: int
    seq: int
    txn: int

    @property
    def payload(self):
        return self.raw[HEADER_LEN:]

    @property
    def type_name(self):
        return TYPE_NAMES.get(self.type, f"type {self.type}")

    def ack_fields(self):
        """(cum, limit, txn, ack_delay, nbits, reserved, bitmap), or None if the body is malformed."""
        body = self.payload
        if len(body) < ACK_BODY_LEN:
            return None
        cum, limit, txn, ack_delay, nbits, reserved = _ACK_BODY.unpack_from(body)
        bitmap = body[ACK_BODY_LEN:]
        if len(bitmap) < nbits // 8:
            return None
        return cum, limit, txn, ack_delay, nbits, reserved, bitmap


def parse(raw):
    """Decode the header. Returns None if the datagram is too short to hold one."""
    if len(raw) < HEADER_LEN:
        return None
    return Packet(raw, *_HEADER.unpack_from(raw))


def describe(raw):
    """A one-line summary for the wire log."""
    pkt = parse(raw)
    if pkt is None:
        return f"{len(raw)} bytes, too short for a header: {raw.hex()}"
    text = f"{pkt.type_name:<9} conn_id={pkt.conn_id:08x}"
    if pkt.version != VERSION:
        text += f" version={pkt.version}"
    if pkt.type in (DATA, PROBE, PROBE_ACK) or pkt.seq or pkt.txn:
        text += f" seq={pkt.seq} txn={pkt.txn}"
    if pkt.flags:
        names = [name for bit, name in ((FLAG_FIN, "FIN"), (FLAG_LIMITED, "LIMITED")) if pkt.flags & bit]
        rest = pkt.flags & ~(FLAG_FIN | FLAG_LIMITED)
        if rest:
            names.append(f"0x{rest:02x}")
        text += f" flags={'|'.join(names)}"
    if pkt.reserved:
        text += f" reserved={pkt.reserved}"
    if pkt.type == ACK:
        fields = pkt.ack_fields()
        if fields is None:
            text += f" malformed ACK body ({len(pkt.payload)} bytes)"
        else:
            cum, limit, txn, ack_delay, nbits, _, bitmap = fields
            text += f" cum={cum} limit={limit} ack_txn={txn} ack_delay={ack_delay}us nbits={nbits}"
            if nbits:
                text += f" bitmap={bitmap[:nbits // 8].hex()}"
    elif len(raw) > HEADER_LEN:
        text += f" +{len(raw) - HEADER_LEN} bytes"
    return text
