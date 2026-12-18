"""Stage 2: stop-and-wait. SPEC.org sections 3.1, 3.2, 5, 6, and 9.

Every case here passes for a sender that keeps one packet in flight and for one that keeps
many, and for a receiver that buffers out-of-order packets and for one that drops them.

The cases are small steps in order: each one adds one behaviour to what the cases before it
already need. Every group tests one role. Receiver groups come first, then sender groups, then
the bad-link groups. A failure carries a "next:" hint that names the smallest missing behaviour.
"""

import socket
import struct
import time

from .. import wire
from ..harness import HOST, Fail, next_step, same_bytes
from ..peer import Peer
from ..registry import case, group
from .s0_refresher import pattern

GUIDE = "guide/2-stop-and-wait"
BEEJ = "https://beej.us/guide/bgnet/html/"
SENDTO = ("Beej's Guide 5.8: sendto() and recvfrom()", BEEJ + "#sendtorecv")
BYTE_ORDER_READING = ("Beej's Guide 3.2: Byte Order", BEEJ + "#byte-order")
HTONS = ("Beej's Guide 9.12: htons(), htonl(), ntohs(), ntohl()", BEEJ + "#htonsman")
SERIALIZATION = ("Beej's Guide 7.5: Serialization, how to pack data", BEEJ + "#serialization")
ENCAPSULATION = ("Beej's Guide 7.6: Son of Data Encapsulation", BEEJ + "#sonofdataencap")
RECVFROM = ("Beej's Guide 9.18: recv(), recvfrom()", BEEJ + "#recvman")
DATAGRAM = ("Beej's Guide 6.3: Datagram Sockets", BEEJ + "#datagram")
SENDTO_MAN = ("Beej's Guide 9.21: send(), sendto()", BEEJ + "#sendman")
BLOCKING = ("Beej's Guide 7.1: Blocking", BEEJ + "#blocking")
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
POLL_MAN = ("Beej's Guide 9.17: poll()", BEEJ + "#pollman")
SOCKET_TYPES = ("Beej's Guide 2.1: Two Types of Internet Sockets", BEEJ + "#two-types-of-internet-sockets")

group("2", "Stop-and-wait")
group("2.1", "Receiver: acknowledging data", chapter=f"{GUIDE}/2.1-receiver-acknowledging-data.org",
      spec="3.1, 3.2, 6.1, 6.2, 6.3", reading=[SENDTO, BYTE_ORDER_READING, HTONS, SERIALIZATION])
group("2.2", "Receiver: the stream on stdout, FIN, and exit", chapter=f"{GUIDE}/2.2-receiver-stream-and-fin.org",
      spec="6.1, 9", reading=[RECVFROM, ENCAPSULATION])
group("2.3", "Sender: sending the stream, FIN, and exit", chapter=f"{GUIDE}/2.3-sender-stream-and-fin.org",
      spec="3.1, 5, 9", reading=[DATAGRAM, SENDTO_MAN, BLOCKING])
group("2.4", "Sender: resending what isn't ACKed", chapter=f"{GUIDE}/2.4-sender-resending.org",
      spec="3.1, 7.3", reading=[BLOCKING, POLL, POLL_MAN])
group("2.5", "Receiver: over a bad link", chapter=f"{GUIDE}/2.5-receiver-bad-link.org",
      spec="6.1, 6.2, 6.3", reading=[SOCKET_TYPES])
group("2.6", "Sender: over a bad link", chapter=f"{GUIDE}/2.6-sender-bad-link.org",
      spec="5, 7.3", reading=[SOCKET_TYPES, POLL])

CONN_ID = 0x5EED1234
ACK_WAIT = 0.2  # seconds the testee gets to ACK; the spec says 2 ms, later stages measure that
QUIET = 0.3     # seconds to watch for a reaction that shouldn't come
FIN = wire.FLAG_FIN

HANDSHAKE_FIRST = "the handshake from stage 1 has to work first: run fpt next 1"


def as_client(t, role="recv"):
    """Start the receiving testee and open a connection to it."""
    testee, port = t.start_server(role, socket.SOCK_DGRAM)
    client = t.endpoint(peer=(HOST, port))
    with next_step(HANDSHAKE_FIRST, "answered the SYN with a SYNACK within 500 ms"):
        client.send(wire.syn(CONN_ID))
        client.expect(wire.SYNACK, 0.5, "SYNACK in reply to the SYN")
    return testee, Peer(t, client, CONN_ID)


def as_server(t, stdin, delay=0.0, role="send", **values):
    """Start the sending testee with `stdin` as its input and accept its connection.

    With `delay`, everything the suite sends takes that long to arrive, the SYNACK included.
    """
    server = t.endpoint()
    testee = t.start_testee(role, stdin_data=stdin, port=server.port, **values)
    with next_step(HANDSHAKE_FIRST, "sent a SYN within 1 s of starting"):
        syn = server.expect(wire.SYN, 1.0, "SYN from the testee")
    time.sleep(delay)
    server.send(wire.synack(syn.conn_id))
    peer = Peer(t, server, syn.conn_id)
    peer.delay = delay
    return testee, peer


def deliver(peer, seq, payload=b"", flags=0, want=None):
    """Send one DATA packet and wait for the ACK that moves cum past it."""
    peer.send_data(seq, payload, flags)
    want = seq + 1 if want is None else want
    return peer.wait_ack(f"ACK with cum={want} for DATA seq={seq}", ACK_WAIT + peer.delay, lambda ack: ack.cum == want)


def expect_cum_unmoved(t, peer, cum, why):
    """For a moment, no ACK may report a cum other than `cum`."""
    start = len(peer.acks)
    peer.pump(QUIET)
    for ack in peer.acks[start:]:
        t.check(ack.cum == cum, f"got an ACK with cum={ack.cum}, {why}")


def receive_stream(t, peer, expected, timeout):
    """Act as the receiver until the testee's stream is complete, then compare it."""
    done = peer.pump(timeout, peer.stream_done)
    peer.check_problems()
    if not done:
        t.check_alive()
        raise Fail(f"the stream isn't complete after {timeout:.0f} s: {peer.progress()}")
    same_bytes(t, peer.stream(), expected, what="the stream")


def expect_exit(t, testee, peer, timeout=5.0, running=None):
    """Keep the connection serviced until the testee exits, and insist on status 0.

    `running` is the hint for a testee that is still running when the time is up.
    """
    peer.pump(timeout, lambda: not testee.alive())
    status = testee.wait(0)
    t.check(status is not None, f"the testee is still running {timeout:.0f} s after its stream was complete and ACKed",
            running, f"exited with status 0 within {timeout:.0f} s once the whole stream was ACKed")
    t.check(status == 0, f"the testee {testee.describe_exit()}, expected status 0",
            "after a normal end of stream the program exits with status 0 (spec 9)",
            "exited with status 0 after a normal end of stream")


def output_hint(got, want):
    """The usual next step for stdout that doesn't match, by what it looks like."""
    if not got:
        return ("write each payload to stdout once everything before it has arrived, and make sure buffered "
                "output reaches stdout before the program exits (spec 6.1)")
    if got.startswith(want):
        return ("stdout carries the payloads and nothing else: no header bytes, no messages of your own "
                "(those go to stderr), no payload a second time (spec 6.1)")
    if want.startswith(got):
        return ("part of the stream is missing on stdout: every payload is written, in seq order, including "
                "the payload of the FIN packet when it has one (spec 6.1, 9)")
    return "stdout has to be the payloads in seq order, byte for byte (spec 6.1)"


def expect_output(t, testee, expected, hint=None, missing=None, extra=None):
    """Compare the testee's stdout with `expected`. `hint` replaces the usual next step for any
    mismatch, `missing` and `extra` only for stdout that is too short or too long."""
    got = testee.stdout()
    if got == expected:
        return
    if hint is None:
        hint = output_hint(got, expected)
        if got and len(got) < len(expected) and missing:
            hint = missing
        elif len(got) > len(expected) and extra:
            hint = extra
    with next_step(hint):
        same_bytes(t, got, expected, what="the testee's stdout")


def byte_order_note(value, expected):
    """A remark for a 32-bit field that holds `expected` with its bytes the wrong way round."""
    if value != expected and value == int.from_bytes(expected.to_bytes(4, "big"), "little"):
        return f" (it holds {expected} in the wrong byte order)"
    return ""


BYTE_ORDER = ("the numbers in the ACK body go in network byte order (big-endian), the same as in the "
              "header (spec 2)")


# --- 2.1 receiver: acknowledging data ----------------------------------------

ACK_LAYOUT = ("after the 16-byte header, an ACK carries a 20-byte body: cum, limit, txn, and ack_delay "
              "(4 bytes each), then nbits and reserved (2 bytes each), 36 bytes in all (spec 3.2)")
ANSWER_DATA = ("after the handshake, keep reading packets and answer every DATA packet with an ACK (type 4), "
               "sent to the address the DATA packet came from; for this step any ACK counts, even a bare "
               "16-byte header (spec 6.2)")


def first_ack(t, testee, peer, payload=b"hello"):
    """Send DATA seq 0 and return the first packet of type ACK that comes back, well-formed or not."""
    start = len(peer.packets)
    sent_at = peer.send_data(0, payload)
    peer.pump(ACK_WAIT, lambda: any(pkt.type == wire.ACK for pkt in peer.packets[start:]))
    for pkt in peer.packets[start:]:
        if pkt.type == wire.ACK:
            return pkt, sent_at
    if not testee.alive():
        raise Fail(f"the receiver {testee.describe_exit()} right after the handshake",
                   "after the handshake the receiver stays: it keeps reading packets and answers each DATA "
                   "packet with an ACK (spec 6.1, 6.2)",
                   "kept running after the handshake and answered the DATA packet with an ACK")
    seen = [wire.describe(pkt.raw) for pkt in peer.packets[start:]] + peer.problems
    if seen:
        raise Fail(f"no ACK within {ACK_WAIT * 1000:.0f} ms of DATA seq=0, only: {'; '.join(seen[:4])}",
                   "a DATA packet is answered with a packet of type ACK (4); a SYNACK only answers a SYN "
                   "(spec 3, 6.2)", "answered the DATA packet with a packet of type ACK (4)")
    raise Fail(f"no ACK within {ACK_WAIT * 1000:.0f} ms of DATA seq=0, and no packet at all from the testee "
               "after the SYNACK", ANSWER_DATA, "answered the DATA packet (seq 0) with a packet of type ACK within 200 ms")


def check_ack_shape(t, pkt, conn_id):
    """The checks of 2.1.2: length, header fields, nbits, and reserved."""
    with next_step(should="sent an ACK of exactly 36 bytes: the 16-byte header with the connection's conn_id "
                          "and 0 in flags, reserved, seq, and txn, then the 20-byte body"):
        _check_ack_shape(t, pkt, conn_id)


def _check_ack_shape(t, pkt, conn_id):
    size = len(pkt.raw)
    t.check(size != wire.HEADER_LEN, "the ACK is 16 bytes long: a header with no body", ACK_LAYOUT)
    t.check(size >= wire.HEADER_LEN + wire.ACK_BODY_LEN,
            f"the ACK is {size} bytes long, expected 36: its body is {size - 16} bytes instead of 20", ACK_LAYOUT)
    t.check(size == 36, f"the ACK is {size} bytes long, expected 36",
            "nothing has arrived above cum, so the ACK has no bitmap: send the 16-byte header and the "
            "20-byte body and nothing after them (spec 3.2)")
    t.check(pkt.version == wire.VERSION, f"the ACK has version={pkt.version}, expected {wire.VERSION}",
            "every packet starts with version 1, the ACK too (spec 2)")
    t.check(pkt.conn_id == conn_id, f"the ACK carries conn_id={pkt.conn_id:08x}, the connection's is {conn_id:08x}",
            "an ACK carries the connection's conn_id in its header, the one the SYN brought (spec 2)")
    header_hint = ("in an ACK's header, flags, reserved, seq, and txn are all 0; the ACK's own numbers go in "
                   "its body (spec 3)")
    t.check(pkt.flags == 0, f"the ACK header has flags={pkt.flags}, expected 0", header_hint)
    t.check(pkt.reserved == 0, f"the ACK header has reserved={pkt.reserved}, expected 0", header_hint)
    t.check(pkt.seq == 0, f"the ACK header has seq={pkt.seq}, expected 0", header_hint)
    t.check(pkt.txn == 0, f"the ACK header has txn={pkt.txn}, expected 0", header_hint)
    nbits, reserved = struct.unpack_from("!HH", pkt.raw, wire.HEADER_LEN + 16)
    t.check(nbits == 0, f"the ACK body has nbits={nbits}, but nothing arrived above cum",
            "nbits is the length of the bitmap; with nothing received above cum there is no bitmap, so "
            "nbits is 0 (spec 3.2, 6.3)")
    t.check(reserved == 0, f"the reserved field in the ACK body is {reserved}, expected 0",
            "the 2-byte reserved field at the end of the ACK body is 0 (spec 3.2)")


def well_formed_ack(t, testee, peer, payload=b"hello"):
    """Send DATA seq 0 and return the ACK for it as peer.Ack, after the checks of 2.1.2."""
    pkt, sent_at = first_ack(t, testee, peer, payload)
    check_ack_shape(t, pkt, peer.conn_id)
    for ack in peer.acks:
        if ack.pkt is pkt:
            return ack, sent_at
    raise RuntimeError("a well-formed ACK was not recorded")


@case("2.1.1", "after the handshake, a DATA packet gets an ACK", role="recv", spec="6.2", next=ANSWER_DATA,
      should="answered the DATA packet (seq 0) with a packet of type ACK within 200 ms")
def data_gets_ack(t):
    """After the handshake, the suite sends one DATA packet with seq 0 and a 5-byte payload. Within
    200 ms a packet of type ACK must come back. What the ACK contains doesn't matter yet; the next
    cases look at that one field at a time."""
    testee, peer = as_client(t)
    first_ack(t, testee, peer)


@case("2.1.2", "the ACK is 36 bytes: a header and a 20-byte body", role="recv", spec="3.2", next=ACK_LAYOUT,
      should="sent an ACK of exactly 36 bytes: the 16-byte header with flags, reserved, seq, and txn at 0, then the 20-byte body with nbits and reserved at 0")
def ack_shape(t):
    """The ACK for a single DATA packet must be exactly 36 bytes: the 16-byte header plus a 20-byte
    body with no bitmap. The header carries version 1, the connection's conn_id, and 0 in flags,
    reserved, seq, and txn. In the body, nbits and reserved must be 0. The other body fields come
    in the next cases."""
    testee, peer = as_client(t)
    pkt, _ = first_ack(t, testee, peer)
    check_ack_shape(t, pkt, peer.conn_id)


CUM_FIRST_MISSING = "cum is the first seq still missing: seq 0 has arrived, so the ACK says cum=1 (spec 6.3)"


@case("2.1.3", "the ACK says cum=1 once seq 0 has arrived", role="recv", spec="6.3", next=CUM_FIRST_MISSING,
      should="said cum=1 in the ACK, because seq 0 has arrived and seq 1 is the first one missing")
def ack_cum(t):
    """The suite sends DATA seq 0. The ACK must report cum=1: every seq before 1 has arrived, and
    seq 1 hasn't."""
    testee, peer = as_client(t)
    ack, _ = well_formed_ack(t, testee, peer)
    note = byte_order_note(ack.cum, 1)
    t.check(ack.cum == 1, f"the ACK says cum={ack.cum}, expected 1{note}", BYTE_ORDER if note else CUM_FIRST_MISSING)


LIMIT_HINT = ("limit tells the sender how far it may go: announce cum plus the window, which starts at 1024 "
              "packets (spec 8)")
ACK_DELAY_HINT = ("ack_delay is the time in microseconds from the arrival of the DATA packet with the highest "
                  "txn to the sending of this ACK; 0 is right when the ACK goes out at once (spec 6.3)")


@case("2.1.4", "the ACK's limit is past cum and its ack_delay is believable", role="recv", spec="6.3, 8",
      should="announced a limit greater than cum, and an ack_delay no larger than the time that really passed")
def ack_limit_delay(t):
    """In the ACK for seq 0, limit must be past cum, otherwise the sender could never send again.
    The reference announces cum + 1024. ack_delay can't claim more time than actually passed
    between the DATA packet and its ACK."""
    testee, peer = as_client(t)
    ack, sent_at = well_formed_ack(t, testee, peer)
    t.check(ack.limit > ack.cum, f"the ACK has limit={ack.limit} with cum={ack.cum}, so the sender could never send again",
            LIMIT_HINT)
    elapsed = int((ack.at - sent_at) * 1e6)
    t.check(ack.ack_delay <= elapsed + 1000,
            f"ack_delay is {ack.ack_delay} us, but only {elapsed} us passed between the DATA and the ACK",
            ACK_DELAY_HINT)


CUM_MOVES_SHOULD = "ACKed each DATA packet that arrived in order with a cum one past its seq"
CUM_MOVES = ("cum moves up with every packet that arrives in order: once seq n has arrived, the first "
             "missing seq is n+1 (spec 6.3)")
TXN_ECHO = ("the ACK's txn repeats the highest txn of the DATA packets received so far, here the txn of the "
            "packet just ACKed (spec 6.3)")


@case("2.1.5", "cum and txn follow along, packet by packet", role="recv", spec="6.3", next=CUM_MOVES,
      should="answered each of the five DATA packets with an ACK whose cum is one past the packet's seq and whose txn is the packet's txn")
def ack_follows(t):
    """The suite sends five DATA packets, one at a time, each after the previous one was ACKed.
    The ACK for seq n must have cum=n+1 and report txn=n."""
    _, peer = as_client(t)
    for seq in range(5):
        with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
            ack = deliver(peer, seq, b"packet %d" % seq)
        note = byte_order_note(ack.txn, seq)
        t.check(ack.txn == seq, f"the ACK for seq={seq} reports txn={ack.txn}, expected {seq}{note}",
                BYTE_ORDER if note else TXN_ECHO)
        t.check(ack.limit > ack.cum, f"the ACK for seq={seq} has limit={ack.limit}, which isn't past cum={ack.cum}",
                LIMIT_HINT)


def next_ack(t, peer, what):
    """The next ACK from the testee, whatever it says. Fails with `what` if none comes."""
    start = len(peer.acks)
    if not peer.pump(ACK_WAIT, lambda: len(peer.acks) > start):
        t.check_alive()
        raise Fail(f"no ACK within {ACK_WAIT * 1000:.0f} ms {what}")
    return peer.acks[start]


DUP_ACKED = ("a DATA packet with a seq before cum is a duplicate: don't store it again, but do answer it with "
             "an ACK, since the sender only resends when it missed the first ACK (spec 6.1, 6.2)")
CUM_IS_STATE = ("cum belongs to the stream, not to the packet just received: it moves only when the packet "
                "whose seq equals cum arrives, so an old copy leaves it where it is (spec 6.1, 6.3)")


@case("2.1.6", "a duplicate is ACKed again and cum stays put", role="recv", spec="6.1",
      next=CUM_IS_STATE,
      should="answered the late second copy of seq 0 with another ACK that still says cum=2, since seq 0 and seq 1 had both arrived, and reports txn=2")
def duplicate_acked(t):
    """The suite sends seq 0 and seq 1 and gets an ACK for each. Then it sends seq 0 again, as a
    retransmission with txn 2. The testee has to ACK the old copy, and the ACK must still say cum=2:
    an old copy doesn't move cum back. It must report txn=2, the duplicate's txn."""
    _, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, b"zero")
        deliver(peer, 1, b"one")
    peer.send_data(0, b"zero")
    with next_step(DUP_ACKED):
        ack = next_ack(t, peer, "after a second copy of seq=0")
    t.check(ack.cum == 2, f"after a second copy of seq=0, the ACK says cum={ack.cum}, expected it to stay at 2",
            CUM_IS_STATE)
    t.check(ack.txn == 2, f"the ACK after the duplicate reports txn={ack.txn}, expected 2",
            "txn in the ACK is the highest txn received, and the duplicate came with txn=2: it counts even "
            "though its payload is discarded (spec 6.3)")


@case("2.1.7", "the ACK reports the highest txn, not the latest", role="recv", spec="6.3",
      should="kept reporting txn=2, the highest txn received, after a late copy with txn=1 arrived")
def ack_highest_txn(t):
    """The suite sends seq 0 with txn 0, then seq 1 with txn 2, and then an older copy of seq 1
    with txn 1 that shows up late. The ACK after the late copy must still report txn=2."""
    _, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, b"zero")
        peer.send_data(1, b"one", txn=2)
        ack = peer.wait_ack("ACK with cum=2", ACK_WAIT, lambda ack: ack.cum == 2)
    t.check(ack.txn == 2, f"the ACK reports txn={ack.txn}, expected 2",
            "the ACK's txn is the txn the DATA packet carried, even when txn values skip a number (spec 6.3)")
    peer.send_data(1, b"one", txn=1)
    with next_step("a late copy is a duplicate and gets an ACK like any duplicate (spec 6.1, 6.2)"):
        ack = peer.wait_ack("ACK after the late copy", ACK_WAIT, lambda ack: ack.cum == 2)
    t.check(ack.txn == 2, f"after a late copy with txn=1, the ACK reports txn={ack.txn}, expected it to stay at 2",
            "the ACK's txn only moves up: keep the highest txn seen; a late copy with a lower txn doesn't "
            "lower it (spec 6.3)")


@case("2.1.8", "a packet that arrives early doesn't derail the receiver", role="recv", spec="6.1",
      should="answered seq 2, which arrived before seq 1, with an ACK that says cum=1, and moved cum past seq 1 once it arrived")
def early_packet(t):
    """After seq 0, the suite sends seq 2 before seq 1. The receiver may keep the early packet or
    drop it, but it has to answer with an ACK that still has cum=1. Then seq 1 arrives. If the
    receiver dropped the early packet, cum is now 2 and the suite sends seq 2 again. Either way
    cum must end up at 3."""
    _, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, b"zero")
    peer.send_data(2, b"two")
    with next_step("a packet that arrives ahead of a gap gets an ACK too, right away: it tells the sender which "
                   "seq is missing (spec 6.2)"):
        ack = next_ack(t, peer, "after seq=2 arrived ahead of seq=1")
    t.check(ack.cum == 1, f"after seq=2 arrived without seq=1, the ACK says cum={ack.cum}, expected 1",
            "cum is the first seq still missing: seq 1 hasn't arrived, so cum stays at 1, whether seq 2 "
            "is kept or dropped (spec 6.3)")
    peer.send_data(1, b"one")
    with next_step("once the missing seq arrives, cum moves past it, and past the early packet too if it was "
                   "kept (spec 6.3)"):
        ack = peer.wait_ack("ACK with cum=2 or cum=3 once seq=1 arrived", ACK_WAIT, lambda ack: ack.cum in (2, 3))
        if ack.cum == 2:
            deliver(peer, 2, b"two")


@case("2.1.9", "payloads of 1456 and 0 bytes are accepted", role="recv", spec="3.1",
      should="ACKed a DATA packet with 1456 bytes of payload and then one with no payload")
def data_size_limits(t):
    """The largest allowed payload is 1456 bytes and the smallest is none at all. The suite sends
    one of each, and both must be ACKed."""
    _, peer = as_client(t)
    with next_step("a payload may be up to 1456 bytes: the receiver takes in datagrams of 16 + 1456 = 1472 "
                   "bytes whole and ACKs them (spec 3.1)"):
        deliver(peer, 0, pattern(1456))
    with next_step("a DATA packet with no payload is still a packet of the stream: it moves cum and gets an ACK "
                   "(spec 3.1)"):
        deliver(peer, 1, b"")


@case("2.1.10", "a DATA packet with an oversized payload is ignored", role="recv", spec="3.1",
      should="ignored the DATA packet with 1457 bytes of payload, and then ACKed a proper seq 0")
def data_oversized(t):
    """The suite sends seq 0 with 1457 bytes of payload, one more than the maximum. No ACK may
    move cum. A proper seq 0 afterward must be ACKed."""
    _, peer = as_client(t)
    peer.send_data(0, bytes(1457), txn=0)
    with next_step("a DATA packet with more than 1456 bytes of payload is ignored: it isn't stored and doesn't "
                   "move cum. To notice that a datagram is too long, read with room for more than 16 + 1456 "
                   "bytes (spec 3.1)"):
        expect_cum_unmoved(t, peer, 0, "but that DATA packet was larger than the protocol allows")
    with next_step("after an ignored packet, the next proper DATA packet is handled as usual (spec 3.1)"):
        deliver(peer, 0, b"hello")


@case("2.1.11", "DATA with the wrong conn_id is ignored", role="recv", spec="2.1",
      should="ignored the DATA packet with a foreign conn_id, and then ACKed the same packet with the right conn_id")
def data_wrong_conn_id(t):
    """The suite sends seq 0 with a conn_id that isn't the connection's. No ACK may move cum.
    The same packet with the right conn_id must then be ACKed."""
    _, peer = as_client(t)
    peer.send_data(0, b"not yours", conn_id=0x0BADF00D, txn=0)
    with next_step("a DATA packet whose conn_id isn't the connection's is ignored, the same as during the "
                   "handshake (spec 2.1)"):
        expect_cum_unmoved(t, peer, 0, "but that DATA packet belonged to a different connection")
    with next_step("after an ignored packet, the next proper DATA packet is handled as usual (spec 2.1)"):
        deliver(peer, 0, b"hello")


# --- 2.2 receiver: the stream on stdout, FIN, and exit -----------------------

FIN_IS_DATA_SHOULD = "ACKed the FIN packet like any DATA packet, with a cum one past the FIN's seq"
FIN_IS_DATA = ("a packet with the FIN flag is a DATA packet like the others: store it and ACK it, so cum "
               "moves past it (spec 9)")
RECEIVER_EXIT = ("once everything up to and including the FIN has arrived and been ACKed, the stream is over: "
                 "exit with status 0; lingering briefly to answer a resent FIN is fine (spec 9)")


def send_stream(t, peer, packets, fin_payload=b""):
    """Send packets in order, each after the previous one was ACKed, then the FIN."""
    for seq, payload in enumerate(packets):
        deliver(peer, seq, payload)
    deliver(peer, len(packets), fin_payload, FIN)


@case("2.2.1", "after the FIN is ACKed, the receiver exits with status 0", role="recv", spec="9",
      should="ACKed the FIN on seq 3 with cum=4 and then exited with status 0 within 5 s")
def receiver_exits(t):
    """The suite sends three DATA packets and then a FIN on seq 3. The FIN must be ACKed with
    cum=4, and the testee must exit with status 0 within 5 s. What it wrote to stdout is checked
    in the next case. If it sends a FIN of its own on the way out, the suite ACKs it."""
    testee, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        for seq, payload in enumerate([b"one,", b"two,", b"three\n"]):
            deliver(peer, seq, payload)
    with next_step(FIN_IS_DATA, FIN_IS_DATA_SHOULD):
        deliver(peer, 3, b"", FIN)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)


@case("2.2.2", "the payloads are on stdout, in order, and nothing else", role="recv", spec="6.1",
      should="written exactly the three payloads to stdout, in order, and nothing else")
def receiver_output(t):
    """The same stream as in 2.2.1: three DATA packets and a FIN on seq 3. After the testee has
    exited, its stdout must be the three payloads in order and nothing else."""
    testee, peer = as_client(t)
    with next_step(FIN_IS_DATA, FIN_IS_DATA_SHOULD):
        send_stream(t, peer, [b"one,", b"two,", b"three\n"])
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"one,two,three\n")


@case("2.2.3", "a FIN on a packet with payload ends the stream too", role="recv", spec="9",
      should="written the payload of the FIN packet to stdout as the last piece of the stream")
def fin_with_payload(t):
    """The suite puts the FIN flag on its last data packet instead of sending it separately. That
    payload is the end of the stream and must show up on stdout."""
    testee, peer = as_client(t)
    hint = ("the FIN flag can sit on a packet that carries data: its payload is the last piece of the stream "
            "and goes to stdout before the end (spec 9)")
    with next_step(FIN_IS_DATA, FIN_IS_DATA_SHOULD):
        send_stream(t, peer, [b"first,"], fin_payload=b"last\n")
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"first,last\n", missing=hint)


@case("2.2.4", "duplicates don't show up twice in the output", role="recv", spec="6.1",
      should="written each payload to stdout once, although every packet arrived twice")
def duplicates_once(t):
    """The suite sends every packet twice, the FIN included. Each payload must appear on stdout
    exactly once."""
    testee, peer = as_client(t)
    packets = [b"one,", b"two,", b"three\n"]
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        for seq, payload in enumerate(packets):
            deliver(peer, seq, payload)
            peer.send_data(seq, payload)
    with next_step(FIN_IS_DATA, FIN_IS_DATA_SHOULD):
        deliver(peer, len(packets), b"", FIN)
    peer.send_data(len(packets), b"", FIN)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"one,two,three\n",
                  extra="each payload goes to stdout exactly once: a duplicate (a seq before cum, or a packet "
                        "already stored) is ACKed, but its payload is discarded (spec 6.1)")


EARLY_FIN = ("the stream ends once everything before the FIN has been delivered, not as soon as the FIN "
             "arrives (spec 9)")


@case("2.2.5", "a FIN that arrives early doesn't cut the stream short", role="recv", spec="9",
      should="kept running when the FIN arrived ahead of seq 1, and written both payloads once seq 1 had arrived")
def fin_early(t):
    """The suite sends seq 0, then the FIN on seq 2, and only then seq 1. End of stream comes
    after everything before the FIN has been delivered, so stdout must have both payloads. A
    receiver that dropped the early FIN gets it again."""
    testee, peer = as_client(t)
    with next_step(CUM_MOVES, CUM_MOVES_SHOULD):
        deliver(peer, 0, b"first,")
    peer.send_data(2, b"", FIN)
    try:
        with next_step("a FIN that arrives ahead of a gap is handled like any early packet: it gets an ACK, and "
                       "cum stays at the first missing seq (spec 6.3, 9)"):
            peer.wait_ack("ACK with cum=1 after the early FIN", ACK_WAIT, lambda ack: ack.cum == 1)
        peer.pump(0.05)
    finally:
        t.check(testee.alive(), f"the testee {testee.describe_exit()} when the FIN arrived, but seq=1 before it "
                "was still missing", EARLY_FIN)
    peer.send_data(1, b"second\n")
    with next_step("once the missing seq arrives, cum moves past it, and past the FIN too if it was kept "
                   "(spec 6.3)"):
        ack = peer.wait_ack("ACK with cum=2 or cum=3 once seq=1 arrived", ACK_WAIT, lambda ack: ack.cum in (2, 3))
        if ack.cum == 2:
            deliver(peer, 2, b"", FIN)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"first,second\n", missing=EARLY_FIN)


@case("2.2.6", "ignored packets leave nothing in the output", role="recv", spec="2.1",
      should="left no trace of the two ignored packets on stdout")
def ignored_not_output(t):
    """Before the real seq 0, the suite sends one with the wrong conn_id and one with an oversized
    payload. Neither may leave a trace on stdout."""
    testee, peer = as_client(t)
    peer.send_data(0, b"WRONG CONNECTION", conn_id=0x0BADF00D, txn=0)
    peer.send_data(0, b"X" * 1457, txn=0)
    peer.pump(0.1)
    with next_step(FIN_IS_DATA, FIN_IS_DATA_SHOULD):
        send_stream(t, peer, [b"real\n"])
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, b"real\n",
                  extra="an ignored packet (wrong conn_id, payload too large) leaves no trace: nothing of it "
                        "goes to stdout (spec 2.1, 3.1)")


@case("2.2.7", "binary data comes through untouched", role="recv", spec="6.1",
      should="written every byte of the payloads to stdout, zero bytes included")
def binary_output(t):
    """The stream contains every byte value, zero bytes included, spread over a full 1456-byte
    packet, an empty packet, and a short one. stdout must match byte for byte. Code that treats
    the payload as a C string fails here."""
    testee, peer = as_client(t)
    every_byte = bytes(range(256))
    packets = [(every_byte * 6)[:1456], b"", b"\x00\x00\xff\x00" + every_byte]
    with next_step(FIN_IS_DATA, FIN_IS_DATA_SHOULD):
        send_stream(t, peer, packets)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    binary = ("the payload is binary data: write exactly as many bytes as it has, zero bytes included; "
              "functions for C strings stop at the first zero byte (spec 6.1)")
    expect_output(t, testee, b"".join(packets), hint=binary)


# --- 2.3 sender: sending the stream, FIN, and exit ---------------------------

SHORT = b"hello farpipe\n"

FIRST_DATA = ("after the handshake, read stdin and send its first bytes in a DATA packet with seq 0 and txn 0 "
              "(spec 3.1, 5)")
READ_ACKS = ("read the ACKs: one whose cum is past the packet in flight covers it, so the sender moves on to "
             "the next piece of stdin with the next seq, and when stdin is at its end, to the FIN (spec 5, 9)")
SEQ_COUNTS_PACKETS = ("seq counts packets, not bytes: each new packet has the seq right after the one before "
                      "(spec 3.1)")
# The stage-neutral form of READ_ACKS, for the shared helpers below that later stages use too
# (get_stream, stalled): it must read correctly with one packet in flight or with a whole window.
STREAM_ACKS = ("read the ACKs: a packet is covered once an ACK's cum is past its seq; stop sending a covered "
               "packet again and go on with the rest of stdin, and with the FIN when stdin is at its end "
               "(spec 5, 9)")
SEND_FIN = ("when stdin is at its end, send a DATA packet with the FIN flag on the next seq, so the receiver "
            "knows the stream is over (spec 9)")
SENDER_EXIT = ("once an ACK covers the FIN, everything has arrived: exit with status 0; lingering briefly is "
               "fine (spec 9)")


def first_data(t, testee, peer, what="DATA packet from the testee", match=lambda pkt: True, hint=FIRST_DATA):
    """The testee's first DATA packet, with a hint for the usual reasons it doesn't come."""
    try:
        return peer.wait_data(what, 1.0, match)
    except Fail as failure:
        if not testee.alive():
            raise Fail(f"the sender {testee.describe_exit()} after the handshake without sending any DATA",
                       hint, "kept running after the handshake and sent its first DATA packet") from None
        failure.next = failure.next or hint
        raise


def stalled(peer):
    """Why the testee's stream stopped short: (message, hint), from the DATA packets seen so far."""
    if not peer.data:
        return "the testee sent no DATA packet at all", FIRST_DATA
    top = -1
    for pkt in peer.data:
        if pkt.seq > top + 1:
            return f"seq jumps from {top} to {pkt.seq}", SEQ_COUNTS_PACKETS
        top = max(top, pkt.seq)
    kept = peer.kept_at.get(top)
    again = sum(1 for pkt in peer.data if pkt.seq == top and kept is not None and pkt.at > kept + 0.05)
    if peer.fin_seq is None and peer.cum > top and again:
        return (f"seq={top} came {again} more times after the suite had ACKed it with cum={peer.cum}, and "
                "nothing came after it", STREAM_ACKS)
    if peer.fin_seq is None and peer.cum > top:
        return f"every packet up to seq={top} is ACKed, but nothing after it came and no FIN", STREAM_ACKS
    return None


def problem_hint(text):
    """The next step for one of the things Peer.check_problems reports."""
    if "conn_id" in text:
        return "every packet of the connection carries version 1 and the conn_id from the SYN (spec 2)"
    if "the maximum is" in text:
        return "until probing has confirmed a larger size, a DATA packet carries at most 1200 bytes (spec 5)"
    if "different payload" in text:
        return SAME_PAYLOAD
    if text.startswith("FIN on seq"):
        return "only the last packet of the stream has the FIN flag, and every copy of it has the same seq (spec 9)"
    if "too short for a header" in text:
        return "every packet starts with the full 16-byte header (spec 2)"
    return None


def stream_should(hint):
    """The "should have" sentence that goes with one of the usual hints for a stream that stalled.
    None for any other hint, so the case's own sentence is used."""
    return {
        FIRST_DATA: "sent its first DATA packet within 1 s of the handshake",
        SEQ_COUNTS_PACKETS: "numbered its packets 0, 1, 2, ... in seq, one per packet",
        READ_ACKS: "moved on to the next packet each time an ACK covered the packet in flight",
        STREAM_ACKS: "stopped sending a packet again once an ACK covered it, and went on with the rest of the stream",
        SEND_FIN: "sent a DATA packet with the FIN flag after the last piece of stdin",
    }.get(hint)


def get_stream(t, testee, peer, expected, timeout, idle=None, incomplete=None, mismatch=None):
    """Act as the receiver until the testee's stream is complete, then compare it.

    With `idle`, give up as soon as the testee has been silent that long: nothing at all after the
    handshake, or nothing since its last packet. `incomplete` and `mismatch` are the hints for a
    stream that doesn't end and for one that ends with the wrong bytes.

    Later stages use this too, so its own hints must not assume stop-and-wait: the stage-2 wording
    (READ_ACKS) is used only when the case passes it as `incomplete`; otherwise a stalled stream
    gets the stage-neutral STREAM_ACKS or the case's `incomplete`.
    """
    deadline = time.monotonic() + timeout
    quiet = None
    while True:
        left = deadline - time.monotonic()
        step = left if idle is None else min(left, 0.25)
        if peer.pump(max(step, 0), peer.stream_done):
            break
        if time.monotonic() >= deadline:
            break
        if idle is not None:
            last = peer.arrivals[-1] if peer.arrivals else getattr(peer, "started", time.monotonic())
            if time.monotonic() - last > idle:
                quiet = idle
                break
    if peer.problems:
        raise Fail(peer.problems[0], problem_hint(peer.problems[0]))
    if callable(incomplete):
        incomplete = incomplete()
    if not peer.stream_done():
        t.check_alive()
        waited = f"the testee has sent nothing for {quiet:.0f} s" if quiet else f"after {timeout:.0f} s"
        diagnosis = stalled(peer)
        if diagnosis and diagnosis[1] is STREAM_ACKS and "times" in diagnosis[0]:
            hint = READ_ACKS if incomplete is READ_ACKS else STREAM_ACKS
            raise Fail(f"the stream isn't complete ({waited}): {diagnosis[0]}", hint, stream_should(hint))
        if peer.fin_seq is None and peer.stream() == expected:
            raise Fail(f"the stream isn't complete ({waited}): all {len(expected)} bytes arrived, but no FIN "
                       "followed", SEND_FIN, stream_should(SEND_FIN))
        diagnosis = stalled(peer)
        if diagnosis and diagnosis[1] is not STREAM_ACKS:
            raise Fail(f"the stream isn't complete ({waited}): {diagnosis[0]}", diagnosis[1], stream_should(diagnosis[1]))
        if diagnosis:
            raise Fail(f"the stream isn't complete ({waited}): {diagnosis[0]}", incomplete or diagnosis[1],
                       stream_should(incomplete or diagnosis[1]))
        raise Fail(f"the stream isn't complete ({waited}): {peer.progress()}", incomplete or SEND_FIN,
                   stream_should(incomplete or SEND_FIN))
    with next_step(mismatch or "the payloads, put together in seq order, are exactly the bytes from stdin, each "
                               "byte once (spec 5)", "sent exactly the bytes from stdin, each one once, in seq order"):
        same_bytes(t, peer.stream(), expected, what="the stream")


def sender(t, stdin):
    testee, peer = as_server(t, stdin)
    peer.started = time.monotonic()
    return testee, peer


@case("2.3.1", "the first DATA packet has seq 0, txn 0, and the start of the stream", role="send", spec="3.1",
      next=FIRST_DATA,
      should="sent a DATA packet with seq 0, txn 0, and the first bytes of stdin within 1 s of the handshake")
def first_data_packet(t):
    """The testee gets 14 bytes on stdin. After the handshake its first DATA packet must arrive
    within 1 s, with seq 0, txn 0, and a payload that is the beginning of the input."""
    testee, peer = sender(t, SHORT)
    peer.on_kept = None
    pkt = first_data(t, testee, peer)
    t.check(pkt.seq == 0 and pkt.txn == 0, f"the first DATA packet has seq={pkt.seq} txn={pkt.txn}, expected 0 for both",
            "the first DATA packet of a stream has seq 0, and the first DATA packet a side sends has txn 0 "
            "(spec 3.1)")
    t.check(pkt.reserved == 0, f"the first DATA packet has its reserved byte set to {pkt.reserved}",
            "the reserved byte of the header is 0 (spec 2)")
    t.check(not pkt.flags & ~(wire.FLAG_FIN | wire.FLAG_LIMITED), f"the first DATA packet has unknown flag bits set: 0x{pkt.flags:02x}",
            "the flags byte only uses FIN (1) and LIMITED (2); every other bit is 0 (spec 2)")
    t.check(len(pkt.payload) > 0, "the first DATA packet has no payload, although there are 14 bytes to send",
            "the input isn't empty, so the first DATA packet carries its first bytes after the header (spec 3.1)")
    t.check(SHORT.startswith(pkt.payload), f"the payload ({pkt.payload!r}) isn't the beginning of the input",
            "the payload is the first bytes of stdin, unchanged, right after the 16-byte header (spec 3.1)")


@case("2.3.2", "an empty stream is just a FIN", role="send", spec="9",
      should="sent a DATA packet with seq 0, the FIN flag, and no payload, because stdin was empty")
def fin_only(t):
    """The testee gets empty input. Its first DATA packet must be seq 0 with the FIN flag and no
    payload."""
    testee, peer = sender(t, b"")
    pkt = first_data(t, testee, peer, hint="with empty input the sender still sends one DATA packet: seq 0, the "
                                           "FIN flag, no payload (spec 9)")
    t.check(pkt.seq == 0, f"the first DATA packet has seq={pkt.seq}, expected 0",
            "the first DATA packet of a stream has seq 0, even when it is the FIN (spec 3.1)")
    t.check(pkt.flags & FIN, "the first DATA packet of an empty stream doesn't have the FIN flag",
            "the packet that ends the stream has the FIN flag (value 1 in the flags byte); with empty input "
            "that is the very first DATA packet (spec 9)")
    t.check(len(pkt.payload) == 0, f"the FIN of an empty stream carries {len(pkt.payload)} bytes",
            "with empty input there is nothing to send: the FIN carries no payload (spec 9)")


NEXT_PACKET = ("read the ACKs: once one arrives whose cum is past the packet in flight, that packet is done, and "
               "the next piece of stdin goes out with the next seq (spec 5)")


@case("2.3.3", "after the ACK for seq 0, the next piece of stdin goes out as seq 1", role="send", spec="5",
      next=NEXT_PACKET, should="sent the next piece of stdin as seq 1 once the ACK with cum=1 had arrived")
def next_packet(t):
    """The testee gets 3000 bytes on stdin, more than one packet holds. The suite ACKs every DATA
    packet. After the ACK with cum=1, a DATA packet with seq 1 must arrive within 1 s, and its
    payload must continue the input right where the payload of seq 0 stopped. The end of the
    stream doesn't matter yet."""
    data = pattern(3000, seed=3)
    testee, peer = sender(t, data)
    with next_step(FIRST_DATA):
        first_data(t, testee, peer, "DATA seq=0", lambda pkt: pkt.seq == 0)
    try:
        second = peer.wait_data("DATA seq=1", 1.0, lambda pkt: pkt.seq == 1)
    except Fail:
        copies = sum(1 for pkt in peer.data if pkt.seq == 0)
        later = [pkt.seq for pkt in peer.data if pkt.seq > 1]
        if later:
            raise Fail(f"after seq=0, the next new DATA packet has seq={later[0]}, expected 1", SEQ_COUNTS_PACKETS,
                       "numbered the packet after seq 0 as seq 1") from None
        if not testee.alive():
            raise Fail(f"the sender {testee.describe_exit()} after seq=0 was ACKed, with 3000 bytes to send",
                       NEXT_PACKET) from None
        if peer.cum >= 1 and copies > 1:
            raise Fail(f"seq=0 came {times(copies)} although the suite ACKed it with cum=1, and no seq=1 followed",
                       NEXT_PACKET) from None
        raise
    zero = peer.held[0]
    t.check(second.payload == data[len(zero):len(zero) + len(second.payload)] and second.payload,
            f"the payload of seq=1 ({len(second.payload)} bytes) isn't the input right after the "
            f"{len(zero)} bytes of seq=0",
            "each new packet carries the next bytes of stdin, right where the previous packet's payload ended "
            "(spec 5)", "sent the bytes of stdin that follow seq 0's payload as the payload of seq 1")


@case("2.3.4", "after the ACK for seq 0, a FIN on seq 1 ends a short stream", role="send", spec="9", next=SEND_FIN,
      should="sent a FIN on the next seq once all of stdin had been ACKed")
def short_stream(t):
    """The testee gets 14 bytes on stdin, which fit in one packet. The suite ACKs every DATA
    packet. After the ACK with cum=1, the testee must end its stream with a FIN (the reference
    sends it as seq 1 without payload) within 2 s. A FIN on seq 0 itself, together with the data,
    is accepted too. The stream must be exactly the input."""
    testee, peer = sender(t, SHORT)
    with next_step(FIRST_DATA):
        first_data(t, testee, peer)
    get_stream(t, testee, peer, SHORT, 2.0, incomplete=SEND_FIN)


@case("2.3.5", "a 3000-byte stream takes several packets and ends with a FIN", role="send", spec="9", next=READ_ACKS,
      should="ended the 3000-byte stream with exactly one FIN, on its highest seq")
def fin_sent(t):
    """The testee gets 3000 bytes on stdin, more than one packet holds. Its stream must end with a
    DATA packet that has the FIN flag. That packet has the highest seq of the stream, and no other
    seq has the flag."""
    data = pattern(3000)
    testee, peer = sender(t, data)
    get_stream(t, testee, peer, data, 5.0, incomplete=READ_ACKS)
    with_fin = sorted({pkt.seq for pkt in peer.data if pkt.flags & FIN})
    only_last = "only the last packet of the stream has the FIN flag, and it has the highest seq (spec 9)"
    t.check(with_fin == [peer.fin_seq], f"FIN was set on seq {', '.join(map(str, with_fin))}", only_last)
    top = max(pkt.seq for pkt in peer.data)
    t.check(peer.fin_seq == top, f"FIN is on seq={peer.fin_seq}, but the stream goes up to seq={top}", only_last)


@case("2.3.6", "a 5000-byte stream arrives intact", role="send", spec="5",
      should="sent all 5000 bytes of stdin in seq order within 5 s, and then a FIN")
def stream_arrives(t):
    """The testee gets 5000 bytes on stdin. The suite ACKs every packet. Put back together in seq
    order, the payloads must be exactly the input, and the stream must be complete within 5 s."""
    data = pattern(5000)
    testee, peer = sender(t, data)
    get_stream(t, testee, peer, data, 5.0, incomplete=READ_ACKS)


@case("2.3.7", "no payload is larger than 1200 bytes", role="send", spec="5",
      should="kept every payload at 1200 bytes or less")
def payload_size(t):
    """Until probing has confirmed a larger size, a DATA packet carries at most 1200 bytes. The
    suite doesn't answer probes, so across a 5000-byte stream no payload may exceed 1200."""
    data = pattern(5000, seed=1)
    testee, peer = sender(t, data)
    get_stream(t, testee, peer, data, 5.0, incomplete=READ_ACKS)
    largest = max(len(pkt.payload) for pkt in peer.data)
    t.check(largest <= wire.BASE_PAYLOAD, f"the largest payload was {largest} bytes, the limit without probing is 1200",
            "until probing has confirmed a larger size, a DATA packet carries at most 1200 bytes of stdin "
            "(spec 5)")


@case("2.3.8", "seq numbers the stream, txn numbers the transmissions", role="send", spec="3.1",
      should="counted txn 0, 1, 2, ... across all DATA packets it sent, and raised seq by one for each new packet")
def seq_and_txn(t):
    """Across a 5000-byte stream, the txn of the DATA packets must count 0, 1, 2, ... in the order
    they're sent, with no gaps and no repeats. Each seq that shows up for the first time must be
    exactly one higher than the highest before it."""
    data = pattern(5000, seed=2)
    testee, peer = sender(t, data)
    get_stream(t, testee, peer, data, 5.0, incomplete=READ_ACKS)
    top = -1
    for index, pkt in enumerate(peer.data):
        t.check(pkt.txn == index, f"DATA packet number {index + 1} has txn={pkt.txn}, expected {index}",
                "txn counts every DATA packet the sender sends, new or resent: 0, 1, 2, ... without gaps or "
                "repeats (spec 3.1)")
        t.check(pkt.seq <= top + 1, f"seq jumps from {top} to {pkt.seq}", SEQ_COUNTS_PACKETS)
        top = max(top, pkt.seq)


@case("2.3.9", "the sender exits with status 0 once everything is ACKed", role="send", spec="9", next=SENDER_EXIT,
      should="exited with status 0 within 5 s once its FIN was ACKed")
def sender_exits(t):
    """After the suite has ACKed the whole stream, FIN included, the testee must exit with status
    0 within 5 s."""
    data = pattern(3000, seed=4)
    testee, peer = sender(t, data)
    get_stream(t, testee, peer, data, 5.0, incomplete=READ_ACKS)
    expect_exit(t, testee, peer, running=SENDER_EXIT)


@case("2.3.10", "the sender doesn't leave while its FIN is unACKed", role="send", spec="9",
      should="kept running while its FIN had no ACK")
def sender_waits_for_fin_ack(t):
    """The suite ACKs the data but never the FIN. For the next 1.5 s the testee must still be
    running: until the FIN is ACKed, it can't know that the receiver has the whole stream."""
    testee, peer = sender(t, SHORT)
    peer.accept = lambda pkt: not pkt.flags & FIN
    peer.pump(1.5, lambda: not testee.alive())
    peer.check_problems()
    t.check(any(pkt.flags & FIN for pkt in peer.data), "the testee never sent a FIN", SEND_FIN)
    t.check(testee.alive(), f"the testee {testee.describe_exit()} although its FIN was never ACKed",
            "keep running until an ACK covers the FIN: until then the receiver may not have the end of the "
            "stream (spec 9)")


# --- 2.4 sender: resending what isn't ACKed ----------------------------------

RESEND = ("when no ACK has covered a packet for a while (200 ms in the reference), send it again: the packet "
          "or its ACK may have been lost (spec 7.3)")
SAME_PAYLOAD = "a resent packet keeps its seq and its payload (spec 3.1)"
NEW_TXN = ("every transmission takes the next txn, a resent packet too: same seq, new and higher txn "
           "(spec 3.1)")


RESEND_IDLE = 3.0  # seconds of silence after which a resend case stops waiting


def times(count):
    return {1: "once", 2: "twice"}.get(count, f"{count} times")


def quiet_for(peer, seconds):
    """True once the testee has sent nothing for `seconds` (counted from the handshake if it has
    sent nothing at all)."""
    last = peer.arrivals[-1] if peer.arrivals else peer.started
    return time.monotonic() - last > seconds


def first_resend(t, testee, peer):
    """Don't ACK anything, and return the first two copies of seq 0."""
    peer.on_kept = None
    first = first_data(t, testee, peer, "DATA seq=0", lambda pkt: pkt.seq == 0)
    with next_step(RESEND):
        again = peer.wait_data("second copy of DATA seq=0", 1.5, lambda pkt: pkt.seq == 0)
    return first, again


@case("2.4.1", "a packet that isn't ACKed is sent again", role="send", spec="7.3", next=RESEND,
      should="sent seq 0 again within 1.5 s, with the same payload, because no ACK came for it")
def data_resent(t):
    """The suite doesn't ACK anything. Seq 0 must arrive a second time within 1.5 s, with the same
    payload. When exactly and with which txn are the next two cases."""
    testee, peer = sender(t, SHORT)
    first, again = first_resend(t, testee, peer)
    t.check(again.payload == first.payload, "the second copy of seq=0 has a different payload", SAME_PAYLOAD)


@case("2.4.2", "the resend waits at least 150 ms", role="send", spec="7.3",
      should="waited at least 150 ms before it sent seq 0 again")
def resend_not_too_soon(t):
    """The suite doesn't ACK anything. The second copy of seq 0 must come no sooner than 150 ms
    after the first (the reference waits 200 ms), but within 1.5 s."""
    testee, peer = sender(t, SHORT)
    first, again = first_resend(t, testee, peer)
    gap = (again.at - first.at) * 1000
    t.check(gap >= 150, f"seq=0 was resent after {gap:.0f} ms, that's too eager (expected 200 ms or more)",
            "resend only after the retransmission timeout has passed without an ACK: 200 ms at the start, "
            "never right away (spec 7.3)")


@case("2.4.3", "a resent packet has a new, higher txn", role="send", spec="3.1", next=NEW_TXN,
      should="given the second copy of seq 0 a higher txn than the first")
def resend_new_txn(t):
    """The suite doesn't ACK anything. The second copy of seq 0 must carry a higher txn than the
    first: a retransmission keeps its seq and payload and gets a new txn."""
    testee, peer = sender(t, SHORT)
    first, again = first_resend(t, testee, peer)
    t.check(again.txn > first.txn, f"the second copy of seq=0 has txn={again.txn}, the first had txn={first.txn}: "
            "a retransmission needs a new, higher txn", NEW_TXN)


@case("2.4.4", "it keeps resending until the ACK comes", role="send", spec="7.3",
      should="kept resending seq 0 until the fourth copy got through and was ACKed")
def resent_until_acked(t):
    """The suite treats the first three copies of seq 0 as lost and ACKs from the fourth on. The
    stream must still arrive complete within 10 s, and every copy of seq 0 must have the same
    payload and a higher txn than the one before. If the testee is silent for 3 s, the case
    stops there."""
    testee, peer = sender(t, SHORT)
    seen = []

    def lose_three(pkt):
        if pkt.seq == 0:
            seen.append(pkt)
            return len(seen) > 3
        return True

    peer.accept = lose_three
    keep_going = ("keep resending as long as no ACK covers the packet, not just once or twice; each copy is a new "
                  "transmission (spec 7.3)")
    if not peer.pump(10.0, lambda: len(seen) > 3 or not testee.alive() or quiet_for(peer, RESEND_IDLE)):
        pass
    if 0 < len(seen) <= 3:
        t.check_alive()
        raise Fail(f"seq=0 came {times(len(seen))}; the suite treated every copy as lost, "
                   f"and no further copy followed within {RESEND_IDLE:.0f} s", keep_going)
    get_stream(t, testee, peer, SHORT, 10.0, idle=RESEND_IDLE, incomplete=READ_ACKS)
    t.check(len({pkt.payload for pkt in seen}) == 1, "the copies of seq=0 don't all carry the same payload", SAME_PAYLOAD)
    txns = [pkt.txn for pkt in seen]
    t.check(txns == sorted(set(txns)), f"the copies of seq=0 have txn {', '.join(map(str, txns))}, expected each one higher than the last",
            NEW_TXN)


@case("2.4.5", "an ACK that doesn't cover the packet doesn't stop the resending", role="send", spec="5",
      should="sent seq 0 again although an ACK with cum=0 arrived, since that ACK covers nothing")
def stale_ack(t):
    """The suite answers seq 0 with the ACK a receiver sends before any data has reached it:
    cum=0. That's what a keepalive that crossed paths with the packet looks like. It acknowledges
    nothing, so seq 0 must be sent again within 1.5 s."""
    testee, peer = sender(t, SHORT)
    peer.on_kept = None
    first_data(t, testee, peer, "DATA seq=0", lambda pkt: pkt.seq == 0)
    peer.endpoint.send(wire.ack(peer.conn_id, cum=0, limit=1024, txn=0))
    with next_step("only an ACK whose cum is past a packet covers it; an ACK with cum=0 acknowledges nothing, so "
                   "seq 0 still has to be resent (spec 5)"):
        peer.wait_data("second copy of DATA seq=0 after an ACK that acknowledged nothing", 1.5, lambda pkt: pkt.seq == 0)


@case("2.4.6", "the FIN is resent until it's ACKed", role="send", spec="9",
      should="resent the FIN until a copy of it was ACKed")
def fin_resent(t):
    """The suite ACKs the data but treats the first two copies of the FIN as lost. The FIN must
    keep coming, each copy with a higher txn, until the suite ACKs the third. If the testee is
    silent for 3 s, the case stops there."""
    testee, peer = sender(t, SHORT)
    fins = []

    def lose_two_fins(pkt):
        if pkt.flags & FIN:
            fins.append(pkt)
            return len(fins) > 2
        return True

    peer.accept = lose_two_fins
    fin_again = "the FIN is resent like any other packet until an ACK covers it (spec 9)"
    peer.pump(10.0, lambda: len(fins) > 2 or not testee.alive() or quiet_for(peer, RESEND_IDLE))
    if 0 < len(fins) <= 2:
        t.check_alive()
        raise Fail(f"the FIN came {times(len(fins))}; the suite treated every copy as "
                   f"lost, and no further copy followed within {RESEND_IDLE:.0f} s", fin_again)
    get_stream(t, testee, peer, SHORT, 10.0, idle=RESEND_IDLE, incomplete=fin_again)
    txns = [pkt.txn for pkt in fins]
    t.check(txns == sorted(set(txns)), f"the copies of the FIN have txn {', '.join(map(str, txns))}, expected each one higher than the last",
            NEW_TXN)


# --- 2.5 receiver: over a bad link -------------------------------------------

BULK = 100 * 1024


@case("2.5.1", "100 KiB arrives intact over a link that loses, duplicates, and reorders", role="recv", spec="6",
      slow=True,
      should="ACKed every packet, written the 100 KiB to stdout exactly once and in order, and exited with status 0")
def bad_link_receive(t):
    """The suite sends 100 KiB in 1200-byte packets and plays a bad link while it does: the first
    copy of every seventh packet is lost, every fifth packet arrives twice, and every eleventh
    packet is overtaken by the one after it. Whatever isn't ACKed within 100 ms is sent again.
    stdout must match the input exactly, and the testee must exit with status 0. If not even the
    first packet is ACKed within 1 s, the case stops there."""
    data = pattern(BULK, seed=8)
    packets = [data[offset:offset + 1200] for offset in range(0, len(data), 1200)]
    testee, peer = as_client(t)
    last = len(packets)  # seq of the FIN

    def send(seq):
        if seq < last:
            peer.send_data(seq, packets[seq])
        else:
            peer.send_data(seq, b"", FIN)

    for seq in range(last + 1):
        if seq % 11 == 6 and seq < last:
            send(seq + 1)
        if seq % 7 != 3:
            send(seq)
        if seq % 5 == 1:
            send(seq)
        patience = 3.0 if peer.acks else 1.0  # nothing ACKed at all yet: no point in waiting long
        deadline = time.monotonic() + patience
        while not peer.pump(0.1, lambda: peer.acked > seq):
            if time.monotonic() > deadline:
                t.check_alive()
                raise Fail(f"DATA seq={seq} was sent repeatedly for {patience:.0f} s and never ACKed",
                           "every DATA packet gets an ACK: duplicates, packets ahead of a gap, and the FIN too; "
                           "cum is the first seq still missing (spec 6.1 to 6.3)")
            send(seq)
    expect_exit(t, testee, peer, running=RECEIVER_EXIT)
    expect_output(t, testee, data,
                  extra="each payload goes to stdout exactly once, also when copies arrive twice or out of "
                        "order (spec 6.1)")


# --- 2.6 sender: over a bad link ---------------------------------------------

IDLE = 5.0  # seconds of silence after which a bad-link sender case gives up


@case("2.6.1", "100 KiB gets through when one DATA packet in seven is lost", role="send", spec="7", slow=True,
      should="resent every lost packet until it was ACKed, delivering all 100 KiB within 60 s, and exited with status 0")
def lossy_data(t):
    """The suite treats every transmission whose txn leaves remainder 3 when divided by 7 as lost.
    Retransmissions get new txn values, so every packet makes it eventually. The stream must
    arrive intact within 60 s and the testee must exit with status 0. If the testee is silent for
    5 s, the case stops there."""
    data = pattern(BULK, seed=5)
    testee, peer = sender(t, data)
    peer.accept = lambda pkt: pkt.txn % 7 != 3
    get_stream(t, testee, peer, data, 60.0, idle=IDLE,
               incomplete="every lost packet is resent until an ACK covers it, however far into the stream "
                          "it is (spec 7.3)")
    expect_exit(t, testee, peer, running=SENDER_EXIT)


@case("2.6.2", "100 KiB gets through when every fifth ACK is lost", role="send", spec="7", slow=True,
      should="resent the packets whose ACK was lost, delivering all 100 KiB within 60 s, and exited with status 0")
def lossy_acks(t):
    """The suite keeps every DATA packet but skips every fifth ACK it would have sent. The sender
    can't tell a lost ACK from a lost packet and has to resend. The stream must arrive intact
    within 60 s and the testee must exit with status 0. If the testee is silent for 5 s, the case
    stops there."""
    data = pattern(BULK, seed=6)
    testee, peer = sender(t, data)
    count = [0]

    def ack_most():
        count[0] += 1
        if count[0] % 5:
            peer.send_ack()
        else:
            t.log("the suite drops this ACK")

    peer.on_kept = ack_most
    get_stream(t, testee, peer, data, 60.0, idle=IDLE,
               incomplete="a lost ACK looks the same as a lost packet: the timeout resends the packet, and the "
                          "ACK for the copy covers it (spec 7.3)")
    expect_exit(t, testee, peer, running=SENDER_EXIT)


@case("2.6.3", "repeated and outdated ACKs do no harm", role="send", spec="5", slow=True,
      should="ignored repeated and outdated ACKs, delivering all 100 KiB within 30 s, and exited with status 0")
def noisy_acks(t):
    """The suite sends every ACK twice and follows it with a copy of the ACK before it, as if the
    link duplicated and reordered them. The sender must take it in stride: the stream arrives
    intact within 30 s, no packet changes its payload, and the testee exits with status 0. If the
    testee is silent for 5 s, the case stops there."""
    data = pattern(BULK, seed=7)
    testee, peer = sender(t, data)
    previous = [None]

    def ack_noisily():
        current = peer.ack_bytes()
        peer.endpoint.send(current)
        peer.endpoint.send(current)
        if previous[0]:
            peer.endpoint.send(previous[0])
        previous[0] = current

    peer.on_kept = ack_noisily
    noisy = ("an ACK whose cum isn't past what is already covered changes nothing: repeated and outdated ACKs "
             "are ignored, and the sender's position only moves forward (spec 5)")
    with next_step(noisy):
        get_stream(t, testee, peer, data, 30.0, idle=IDLE, incomplete=noisy, mismatch=noisy)
    expect_exit(t, testee, peer, running=SENDER_EXIT)
