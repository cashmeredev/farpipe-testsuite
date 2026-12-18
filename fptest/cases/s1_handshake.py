"""Stage 1: packet header and handshake, SPEC.org sections 2 through 4.

1.1 tests the receiving program as the side that accepts a connection, 1.2 the sending program as
the side that opens one. In 1.2 the order is: send a SYN, wait for an answer, read it, resend when
none comes, stop resending once it has come, and only then the exact timing of the retries.
"""

import socket
import time

from .. import wire
from ..harness import HOST, Fail, free_port, next_step
from ..registry import case, group

GUIDE = "guide/1-packet-format-and-handshake"
BEEJ = "https://beej.us/guide/bgnet/html/"
BYTE_ORDER = ("Beej's Guide 3.2: Byte Order", BEEJ + "#byte-order")
HTONS = ("Beej's Guide 9.12: htons(), htonl(), ntohs(), ntohl()", BEEJ + "#htonsman")
SERIALIZATION = ("Beej's Guide 7.5: Serialization, how to pack data", BEEJ + "#serialization")
SENDTO = ("Beej's Guide 5.8: sendto() and recvfrom()", BEEJ + "#sendtorecv")
DATAGRAM = ("Beej's Guide 6.3: Datagram Sockets", BEEJ + "#datagram")
CONNECT = ("Beej's Guide 5.4: connect()", BEEJ + "#connect")
BLOCKING = ("Beej's Guide 7.1: Blocking", BEEJ + "#blocking")
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
POLL_MAN = ("Beej's Guide 9.17: poll()", BEEJ + "#pollman")
ERRNO = ("Beej's Guide 9.10: errno", BEEJ + "#errnoman")
GETRANDOM = ("Linux manual page: getrandom(2)", "https://man7.org/linux/man-pages/man2/getrandom.2.html")
CLOCK = ("Linux manual page: clock_gettime(3)", "https://man7.org/linux/man-pages/man3/clock_gettime.3.html")

group("1", "Packet format and handshake")
group("1.1", "Receiver: accepting a connection", chapter=f"{GUIDE}/1.1-receiver-accepting-a-connection.org",
      spec="2, 2.1, 3, 4.1, 4.3, 4.4", reading=[DATAGRAM, SENDTO, BYTE_ORDER, HTONS, SERIALIZATION])
group("1.2", "Sender: opening a connection", chapter=f"{GUIDE}/1.2-sender-opening-a-connection.org",
      spec="2, 2.1, 4.1, 4.2", reading=[CONNECT, SENDTO, BLOCKING, POLL, POLL_MAN, ERRNO, GETRANDOM, CLOCK])

CONN_ID = 0x5EED1234
QUIET = 0.3  # seconds to watch for a reply that shouldn't come


def acceptor(t):
    """Start the testee that waits for a connection. The suite plays the client."""
    testee, port = t.start_server("recv", socket.SOCK_DGRAM)
    return testee, port, t.endpoint(peer=(HOST, port))


def connector(t):
    """Start the testee that opens a connection. The suite plays the server."""
    server = t.endpoint()
    testee = t.start_testee("send", port=server.port)
    return testee, server


def swapped(value):
    """`value` with its four bytes in the opposite order."""
    return int.from_bytes(value.to_bytes(4, "big"), "little")


def check_header(t, pkt, what, conn_id=None):
    t.check(len(pkt.raw) == wire.HEADER_LEN,
            f"{what} is {len(pkt.raw)} bytes long, expected exactly {wire.HEADER_LEN}")
    t.check(pkt.version == wire.VERSION, f"{what} has version {pkt.version}, expected {wire.VERSION}")
    t.check(pkt.flags == 0, f"{what} has flags 0x{pkt.flags:02x}, expected 0")
    t.check(pkt.reserved == 0, f"{what} has its reserved byte set to {pkt.reserved}, expected 0")
    t.check(pkt.seq == 0 and pkt.txn == 0, f"{what} has seq={pkt.seq} txn={pkt.txn}, expected 0 for both")
    if conn_id is not None and pkt.conn_id != conn_id and pkt.conn_id == swapped(conn_id):
        t.check(False, f"{what} has conn_id {pkt.conn_id:08x}, expected {conn_id:08x}: the same bytes in the "
                       "opposite order",
                "the conn_id is a 4-byte number in network byte order (big-endian): convert it with ntohl() "
                "when reading and htonl() when writing, or copy the four bytes unchanged (spec 2)")
    if conn_id is not None:
        t.check(pkt.conn_id == conn_id,
                f"{what} has conn_id {pkt.conn_id:08x}, expected {conn_id:08x}")


def expect_silence(t, endpoint, duration, why):
    got = endpoint.recv(duration)
    if got is not None:
        raise Fail(f"got a reply ({wire.describe(got[0])}), {why}")


ANSWER_SYN = ("read a datagram, and if it is a SYN (type 1), send a SYNACK (type 2) with the same conn_id back "
              "to the address it came from (spec 4.1)")


def handshake(t, client, conn_id=CONN_ID, first=False):
    """Send a SYN and wait for the SYNACK. With `first`, a failure points back at 1.1.1."""
    client.send(wire.syn(conn_id))
    if not first:
        return client.expect(wire.SYNACK, 0.5, "SYNACK in reply to the SYN")
    with next_step(ANSWER_SYN, "answered the SYN with a SYNACK within 500 ms"):
        return client.expect(wire.SYNACK, 0.5, "SYNACK in reply to the SYN")


# --- 1.1 receiver: accepting a connection ------------------------------------

SYNACK_LAYOUT = ("the SYNACK is the 16-byte header and nothing else: version 1, type 2, the conn_id, and 0 in "
                 "flags, reserved, seq, and txn, every number in network byte order (spec 2, 3)")
ECHO_CONN_ID = ("the SYNACK carries the conn_id of the SYN it answers: read the SYN's conn_id and write the same "
                "value into the SYNACK (spec 4.1)")
ANSWER_AGAIN = ("a SYN with the connection's conn_id from the peer's address gets another SYNACK, every time it "
                "comes, also after the handshake (spec 4.3)")
DROP_SHORT = ("a datagram shorter than 16 bytes isn't a packet: drop it without an answer and without reading "
              "past its end, keep running, and keep waiting for a SYN (spec 2.1)")
DROP_VERSION = "drop a packet whose version isn't 1, without an answer, and keep waiting for a SYN (spec 2.1)"
ONLY_SYN = ("until there is a connection, answer only a SYN: every other packet type is dropped without an "
            "answer (spec 4.1)")
ONE_PEER = ("remember the address the first SYN came from; after the handshake, drop every packet from any "
            "other address, whatever its conn_id (spec 4.4)")
ONE_CONN_ID = ("after the handshake, drop packets from the peer whose conn_id isn't the connection's: no answer, "
               "and nothing you send carries their conn_id (spec 4.4)")


@case("1.1.1", "a SYN gets a SYNACK", role="recv", spec="4.1", next=ANSWER_SYN,
      should="answered the SYN with a SYNACK within 500 ms")
def syn_answered(t):
    """The suite sends a SYN. A SYNACK must come back within 500 ms."""
    _, _, client = acceptor(t)
    handshake(t, client)


@case("1.1.2", "the SYNACK is a clean 16-byte header", role="recv", spec="2", next=SYNACK_LAYOUT,
      should="sent a SYNACK of exactly 16 bytes, with version 1 and 0 in flags, reserved, seq, and txn")
def synack_header(t):
    """The SYNACK must be exactly 16 bytes long, with version 1 and with flags, the reserved byte,
    seq, and txn all set to 0."""
    _, _, client = acceptor(t)
    check_header(t, handshake(t, client, first=True), "the SYNACK")


@case("1.1.3", "the SYNACK echoes the SYN's conn_id", role="recv", spec="4.1", next=ECHO_CONN_ID,
      should="put the SYN's conn_id into the SYNACK, for each of the four IDs")
def synack_conn_id(t):
    """The client chooses the conn_id and the server adopts it. Checked with four IDs, each
    against a fresh testee: 00000000, ffffffff, 12345678, and 80000001."""
    for conn_id in (0x00000000, 0xFFFFFFFF, 0x12345678, 0x80000001):
        testee, _, client = acceptor(t)
        check_header(t, handshake(t, client, conn_id, first=True), f"the SYNACK for conn_id {conn_id:08x}", conn_id)
        testee.stop()
        client.close()


@case("1.1.4", "a repeated SYN gets another SYNACK", role="recv", spec="4.3", next=ANSWER_AGAIN,
      should="answered each of the three identical SYNs with a SYNACK within 500 ms")
def syn_repeated(t):
    """SYNACKs get lost. When that happens the client resends its SYN, and the server has to
    answer again. The suite sends the same SYN three times, 200 ms apart, and expects a SYNACK
    each time."""
    _, _, client = acceptor(t)
    for attempt in ("first", "second", "third"):
        client.send(wire.syn(CONN_ID))
        pkt = client.expect(wire.SYNACK, 0.5, f"SYNACK in reply to the {attempt} SYN")
        t.check(pkt.conn_id == CONN_ID, f"the {attempt} SYNACK has conn_id {pkt.conn_id:08x}", ECHO_CONN_ID)
        time.sleep(0.2)


@case("1.1.5", "datagrams shorter than a header are ignored", role="recv", spec="2.1", next=DROP_SHORT,
      should="ignored the datagrams of 0, 1, and 15 bytes, kept running, and then answered a proper SYN")
def short_ignored(t):
    """Before sending any SYN, the suite sends datagrams of 0, 1, and 15 bytes. Nothing may come
    back, the testee must keep running, and a proper SYN afterward must still get an answer."""
    testee, _, client = acceptor(t)
    for raw in (b"", b"\x01", wire.syn(CONN_ID)[:15]):
        client.send(raw)
        expect_silence(t, client, QUIET, f"but a {len(raw)}-byte datagram isn't a packet")
    t.check(testee.alive(), f"the testee {testee.describe_exit()} after a short datagram")
    handshake(t, client)


@case("1.1.6", "a SYN with a different version is ignored", role="recv", spec="2.1", next=DROP_VERSION,
      should="left the SYNs with version 0 and 2 unanswered, then answered the version 1 SYN")
def version_ignored(t):
    """SYNs with version 0 and version 2 must go unanswered. A version 1 SYN afterward must be
    answered."""
    _, _, client = acceptor(t)
    for version in (0, 2):
        client.send(wire.syn(CONN_ID, version=version))
        expect_silence(t, client, QUIET, f"but version {version} isn't this protocol")
    handshake(t, client)


@case("1.1.7", "only a SYN opens a connection", role="recv", spec="4.1", next=ONLY_SYN,
      should="left the SYNACK, DATA, ACK, and type 99 packets unanswered, then answered the SYN")
def only_syn_opens(t):
    """Before sending any SYN, the suite sends a SYNACK, a DATA packet with a payload, an ACK, and
    a packet with the unknown type 99. None of them may be answered. A SYN afterward must be."""
    _, _, client = acceptor(t)
    strangers = (
        wire.synack(CONN_ID),
        wire.data(CONN_ID, 0, 0, b"too early"),
        wire.ack(CONN_ID, 0, 1024, 0),
        wire.header(99, CONN_ID),
    )
    for raw in strangers:
        client.send(raw)
        expect_silence(t, client, QUIET, "but only a SYN may open a connection")
    handshake(t, client)


@case("1.1.8", "after the handshake, a second address is ignored", role="recv", spec="4.4", next=ONE_PEER,
      should="left the second address's SYN unanswered and answered the first client's repeated SYN")
def second_address_ignored(t):
    """A listener serves one connection, with whoever sent the first SYN. After the handshake, a
    second suite socket sends a SYN with the same conn_id from a different port. It must not get
    a SYNACK within 500 ms: a matching conn_id alone doesn't make a packet part of the
    connection. The first client then resends its SYN and must still get an answer."""
    _, port, client = acceptor(t)
    handshake(t, client, first=True)
    stranger = t.endpoint(peer=(HOST, port))
    stranger.send(wire.syn(CONN_ID))
    stranger.expect_none(wire.SYNACK, 0.5, "but the listener already belongs to a different address")
    client.send(wire.syn(CONN_ID))
    with next_step(ANSWER_AGAIN):
        client.expect(wire.SYNACK, 0.5, "SYNACK for the first client after the stranger was ignored")


@case("1.1.9", "after the handshake, a different conn_id is ignored", role="recv", spec="4.4", next=ONE_CONN_ID,
      should="left the SYN with the other conn_id unanswered, and sent nothing with any conn_id but the connection's")
def other_conn_id_ignored(t):
    """After the handshake, the suite sends a SYN with a different conn_id from the same address.
    It must go unanswered, and every packet the testee sends over the next 500 ms must carry the
    connection's conn_id."""
    _, _, client = acceptor(t)
    handshake(t, client, first=True)
    client.send(wire.syn(0x0BADF00D))
    for pkt in client.packets(0.5):
        t.check(pkt.type != wire.SYNACK, "got a SYNACK for a SYN with a conn_id that isn't the connection's")
        t.check(pkt.conn_id == CONN_ID,
                f"got a {pkt.type_name} with conn_id {pkt.conn_id:08x}, but the connection's is {CONN_ID:08x}")


# --- 1.2 sender: opening a connection ------------------------------------------

SEND_SYN = ("right after starting, send a SYN (type 1) over UDP to the host and port given on the command line: "
            "16 bytes, version 1, a conn_id, and 0 in flags, reserved, seq, and txn (spec 2, 4.1)")
RANDOM_ID = ("take the conn_id from a source of randomness, such as getrandom(), so that programs started in the "
             "same second get different IDs (spec 4.1)")
WAIT_FOR_ANSWER = ("after sending the SYN, don't exit: wait for the answer by reading from the socket (spec 4.2)")
READ_ANSWER = ("after sending the SYN, read from the socket: the server's answer, a SYNACK, arrives there "
               "(spec 4.1, 4.2)")
RESEND = ("wait for the answer only for a limited time, for example with poll() and a timeout; when the time "
          "runs out and nothing has come, send the SYN again and wait again (spec 4.2)")
STOP_RESENDING = ("once a SYNACK with the connection's conn_id has arrived, the handshake is complete: stop "
                  "sending SYNs (spec 4.2)")
SAME_SYN = ("a resent SYN is the same 16 bytes as the first one: choose the conn_id once, at the start, and keep "
            "it (spec 4.2)")
SAME_SOCKET = ("send every SYN from the same socket: a new socket gets a new port, and the server's answer would "
               "go to the old one (spec 4.2)")
FIRST_WAIT = ("wait 250 ms for an answer before the first retry, measured with a clock that only moves forward, "
              "such as clock_gettime() with CLOCK_MONOTONIC (spec 4.2)")
DOUBLING = ("double the wait after each retry: 250 ms, then 500 ms, then 1 s, and so on up to 8 s; measure each "
            "wait from the moment the SYN went out (spec 4.2)")
LATE_SYNACK = ("a SYNACK that answers a resent SYN completes the handshake just as well: stop sending SYNs "
               "(spec 4.2)")
CHECK_CONN_ID = ("a SYNACK whose conn_id isn't the connection's doesn't complete the handshake: ignore it and "
                 "keep resending the SYN (spec 2.1, 4.2)")
CHECK_MALFORMED = ("a SYNACK with a version other than 1, or a datagram shorter than 16 bytes, doesn't complete "
                   "the handshake: ignore it, without reading past its end, and keep resending the SYN (spec 2.1, 4.2)")
ACK_COUNTS = ("a DATA or ACK packet with the connection's conn_id also completes the handshake, because the "
              "SYNACK may have been lost while the server is already talking (spec 4.2)")
REFUSED = ("ECONNREFUSED from a send or receive call only means that nobody was listening yet: don't exit, keep "
           "resending the SYN on schedule (spec 4.2)")
GIVE_UP = ("when no answer has come 10 s after the first SYN, give up and exit with a nonzero status (spec 4.2)")


def first_syn(t, server, timeout=1.0):
    with next_step(SEND_SYN, "sent a SYN within 1 s of starting"):
        return server.expect(wire.SYN, timeout, "SYN from the testee")


def syns_within(server, duration):
    return [pkt for pkt in server.packets(duration) if pkt.type == wire.SYN]


def expect_no_more_syns(t, server, duration=1.5):
    late = len(syns_within(server, duration))
    t.check(not late, f"the testee sent {late} more SYN{'s' if late != 1 else ''} after the handshake was complete")


def unread_bytes(port):
    """Bytes waiting unread in the receive queue of the UDP socket bound to `port`.

    0 if no such socket exists (any more), None if /proc/net isn't available (not Linux).
    """
    found_file = False
    total = 0
    for name in ("udp", "udp6"):
        try:
            with open(f"/proc/net/{name}") as table:
                lines = table.readlines()[1:]
        except OSError:
            continue
        found_file = True
        for line in lines:
            fields = line.split()
            if len(fields) < 5 or int(fields[1].rsplit(":", 1)[1], 16) != port:
                continue
            total += int(fields[4].split(":")[1], 16)
    return total if found_file else None


@case("1.2.1", "the first packet is a clean SYN", role="send", spec="4.1", next=SEND_SYN,
      should="sent a SYN within 1 s of starting: 16 bytes, version 1, and 0 in flags, reserved, seq, and txn")
def syn_header(t):
    """The testee is started with the suite's address. Its first datagram must arrive within 1 s
    and be a SYN: exactly 16 bytes, version 1, with flags, the reserved byte, seq, and txn all
    set to 0."""
    _, server = connector(t)
    got = server.recv(1.0)
    if got is None:
        t.check_alive()
        raise Fail("no datagram from the testee within 1000 ms")
    pkt = wire.parse(got[0])
    t.check(pkt is not None, f"the first datagram is {len(got[0])} bytes, too short for a header")
    t.check(pkt.type == wire.SYN, f"the first packet is a {pkt.type_name}, expected a SYN")
    check_header(t, pkt, "the SYN")


@case("1.2.2", "every connection gets a fresh random conn_id", role="send", spec="4.1", next=RANDOM_ID,
      should="chosen a different conn_id each of the three times it was started")
def conn_id_random(t):
    """The testee is started three times in quick succession, and all three conn_ids must differ.
    An ID derived from the clock in seconds fails here: it has to come from a random source."""
    ids = []
    for _ in range(3):
        testee, server = connector(t)
        ids.append(first_syn(t, server).conn_id)
        testee.stop()
        server.close()
    shown = ", ".join(f"{conn_id:08x}" for conn_id in ids)
    t.check(len(set(ids)) == 3, f"three connections used these conn_ids: {shown}")


@case("1.2.3", "with no answer yet, the testee waits instead of exiting", role="send", spec="4.2",
      next=WAIT_FOR_ANSWER, should="kept running for at least 1 s after its first SYN while no answer had come")
def waits_for_answer(t):
    """The suite receives the SYN and doesn't answer. One second later the testee must still be
    running: it is waiting for an answer. Whether it sends more SYNs meanwhile doesn't matter yet."""
    testee, server = connector(t)
    first_syn(t, server)
    server.packets(1.0)
    t.check(testee.alive(), f"the testee {testee.describe_exit()} within 1 s of its SYN, without an answer")


@case("1.2.4", "the SYNACK gets read", role="send", spec="4.1, 4.2", next=READ_ANSWER,
      should="read the SYNACK from its socket within 500 ms of its arrival")
def synack_read(t):
    """The suite answers the first SYN with a SYNACK. Within 500 ms the testee has to take it out
    of its socket: the suite looks at the socket's receive queue (on Linux, in /proc/net/udp).
    What the testee does after reading it doesn't matter yet; exiting with status 0 is fine."""
    testee, server = connector(t)
    syn = first_syn(t, server)
    with next_step(WAIT_FOR_ANSWER, "kept running after its SYN to wait for the answer"):
        t.check(testee.alive(), f"the testee {testee.describe_exit()} before the suite could answer its SYN")
    port = syn.addr[1]
    server.send(wire.synack(syn.conn_id))
    deadline = time.monotonic() + 0.5
    waiting = unread_bytes(port)
    if waiting is None:
        t.log("this system has no /proc/net/udp, so the suite can't see the socket's receive queue; "
              "only checking that the testee doesn't fail")
        server.packets(0.5)
        t.check_alive()
        return
    while waiting and time.monotonic() < deadline and testee.alive():
        time.sleep(0.01)
        waiting = unread_bytes(port)
    if not testee.alive():
        t.check_alive()
        t.log(f"the testee {testee.describe_exit()}")
        return
    t.check(not waiting, f"the SYNACK is still unread in the testee's socket 500 ms after it arrived "
                         f"({waiting} bytes waiting in the socket's receive queue)")
    t.log("the SYNACK was read")


@case("1.2.5", "an unanswered SYN is sent again", role="send", spec="4.2", next=RESEND,
      should="sent its SYN a second time within 1.5 s, because no answer had come")
def syn_resent(t):
    """The suite doesn't answer. A second SYN must arrive within 1.5 s of the first. How long the
    testee waits before resending is checked later, in 1.2.8 and 1.2.9."""
    _, server = connector(t)
    first_syn(t, server)
    server.expect(wire.SYN, 1.5, "second SYN (the suite hadn't answered the first)")


@case("1.2.6", "no more SYNs after the SYNACK", role="send", spec="4.2", next=STOP_RESENDING,
      should="stopped sending SYNs once the SYNACK had arrived")
def synack_stops_syn(t):
    """The suite answers the first SYN with a SYNACK. No further SYN may arrive in the next 1.5 s.
    Other packets are fine."""
    _, server = connector(t)
    syn = first_syn(t, server)
    server.send(wire.synack(syn.conn_id))
    expect_no_more_syns(t, server)


@case("1.2.7", "a resent SYN is identical and comes from the same port", role="send", spec="4.2", next=SAME_SYN,
      should="resent exactly the same 16 bytes, from the same port, while no answer came")
def syn_unchanged(t):
    """The suite doesn't answer and collects the SYNs that arrive within 1.2 s of the testee's
    start. There must be at least two, all byte-for-byte identical (same conn_id) and all from the
    same port."""
    _, server = connector(t)
    syns = syns_within(server, 1.2)
    t.check_alive()
    with next_step(RESEND, "sent its SYN at least twice within 1.2 s, because no answer had come"):
        t.check(len(syns) >= 2, f"got {len(syns)} SYN{'s' if len(syns) != 1 else ''} in 1200 ms, expected at least 2")
    t.check(len({pkt.raw for pkt in syns}) == 1,
            "the SYNs aren't identical, conn_ids seen: "
            + ", ".join(sorted({f"{pkt.conn_id:08x}" for pkt in syns})))
    t.check(len({pkt.addr for pkt in syns}) == 1, "the SYNs came from different ports", SAME_SOCKET)


def measured_gaps(syns):
    return [(later.at - earlier.at) * 1000 for earlier, later in zip(syns, syns[1:])]


@case("1.2.8", "the first retry comes after 250 ms", role="send", spec="4.2", next=FIRST_WAIT,
      should="sent its second SYN 250 ms after the first (accepted: 200-450 ms)")
def first_retry(t):
    """The suite doesn't answer and measures the time between the first and the second SYN. Expected:
    250 ms. Accepted: 200-450 ms."""
    _, server = connector(t)
    first = first_syn(t, server)
    with next_step(RESEND, "sent its SYN a second time within 1 s, because no answer had come"):
        second = server.expect(wire.SYN, 1.0, "second SYN")
    gap = (second.at - first.at) * 1000
    t.check(gap >= 200, f"the second SYN came {gap:.0f} ms after the first, too soon (accepted: 200-450 ms)")
    t.check(gap <= 450, f"the second SYN came {gap:.0f} ms after the first, too late (accepted: 200-450 ms)")


@case("1.2.9", "the SYN retry interval doubles: 250, 500, 1000 ms", role="send", spec="4.2", next=DOUBLING,
      should="waited 250, 500, and then 1000 ms between its SYNs (accepted: 200-450, 400-800, 800-1500 ms), "
             "sending at least 3 SYNs in the first 1.2 s")
def syn_backoff(t):
    """The suite doesn't answer and measures the gaps between the first four SYNs. The expected
    gaps are 250, 500, and 1000 ms. Accepted ranges: 200-450, 400-800, and 800-1500 ms. At least
    three SYNs must arrive within 1.2 s of the testee's start."""
    _, server = connector(t)
    started = time.monotonic()
    syns = syns_within(server, 2.6)
    t.check_alive()
    early = sum(1 for pkt in syns if pkt.at - started <= 1.2)
    t.check(early >= 3, f"got {early} SYN{'s' if early != 1 else ''} in the first 1200 ms, expected at least 3")
    t.check(len(syns) >= 4, f"got {len(syns)} SYN{'s' if len(syns) != 1 else ''} in 2600 ms, expected at least 4")
    gaps = measured_gaps(syns)[:3]
    measured = ", ".join(f"{gap:.0f}" for gap in gaps)
    for gap, (low, high) in zip(gaps, ((200, 450), (400, 800), (800, 1500))):
        t.check(low <= gap <= high, f"the gaps were {measured} ms, and {gap:.0f} ms falls outside {low}-{high} ms")


@case("1.2.10", "a late SYNACK still completes the handshake", role="send", spec="4.2", next=LATE_SYNACK,
      should="stopped sending SYNs once the SYNACK for its third SYN had arrived")
def late_synack(t):
    """The suite lets two SYNs go by and answers the third. After that, no further SYN may arrive
    within 1.5 s."""
    _, server = connector(t)
    for number in ("first", "second", "third"):
        with next_step(RESEND, "kept resending its SYN while no answer came"):
            syn = server.expect(wire.SYN, 1.5, f"{number} SYN")
    server.send(wire.synack(syn.conn_id))
    expect_no_more_syns(t, server)


@case("1.2.11", "a SYNACK with the wrong conn_id is ignored", role="send", spec="2.1", next=CHECK_CONN_ID,
      should="ignored the SYNACK with the wrong conn_id, resent its SYN, and stopped once the correct SYNACK came")
def foreign_synack(t):
    """The suite answers the first SYN with a SYNACK carrying a different conn_id. The testee must
    not accept it and must resend its SYN. The correct SYNACK then completes the handshake."""
    _, server = connector(t)
    syn = first_syn(t, server)
    server.send(wire.synack(syn.conn_id ^ 0x00010000))
    server.expect(wire.SYN, 0.8, "resent SYN after a SYNACK with the wrong conn_id")
    server.send(wire.synack(syn.conn_id))
    with next_step(STOP_RESENDING):
        expect_no_more_syns(t, server)


@case("1.2.12", "a malformed SYNACK is ignored", role="send", spec="2.1", next=CHECK_MALFORMED,
      should="ignored the version 2 SYNACK and the 15-byte one, resent its SYN, and stopped once the correct SYNACK came")
def broken_synack(t):
    """The suite answers the first SYN with a version 2 SYNACK and with a SYNACK truncated to 15
    bytes. The testee must accept neither and must resend its SYN. The correct SYNACK then
    completes the handshake."""
    testee, server = connector(t)
    syn = first_syn(t, server)
    server.send(wire.synack(syn.conn_id, version=2))
    server.send(wire.synack(syn.conn_id)[:15])
    server.expect(wire.SYN, 0.8, "resent SYN after two malformed SYNACKs")
    t.check(testee.alive(), f"the testee {testee.describe_exit()} after a malformed SYNACK")
    server.send(wire.synack(syn.conn_id))
    with next_step(STOP_RESENDING):
        expect_no_more_syns(t, server)


@case("1.2.13", "an ACK with the right conn_id also completes the handshake", role="send", spec="4.2",
      next=ACK_COUNTS, should="stopped sending SYNs once an ACK with its conn_id had arrived")
def ack_opens(t):
    """The SYNACK can get lost while the server is already talking, so a DATA or ACK packet with
    the connection's conn_id counts as an answer too. The suite answers the first SYN with an ACK
    instead of a SYNACK. No further SYN may arrive in the next 1.5 s."""
    _, server = connector(t)
    syn = first_syn(t, server)
    server.send(wire.ack(syn.conn_id, cum=0, limit=1024, txn=0))
    expect_no_more_syns(t, server)


@case("1.2.14", "a closed port isn't fatal: the SYN is resent", role="send", spec="4.2", next=REFUSED,
      should="kept running while the port was closed and sent a SYN within 1 s once it was open")
def port_closed_at_first(t):
    """At first nothing is listening on the port. The suite's kernel answers the first SYN with
    an ICMP "port unreachable", which a connected UDP socket reports as ECONNREFUSED on the next
    call. The testee has to keep going. 120 ms after it starts, the suite opens the port and must
    receive a resent SYN within 1 s."""
    port = free_port(socket.SOCK_DGRAM)
    testee = t.start_testee("send", port=port)
    time.sleep(0.12)
    t.check(testee.alive(), f"the testee {testee.describe_exit()} while the port was still closed")
    server = t.endpoint(port)
    t.log(f"port {port} is open now")
    with next_step(REFUSED):
        server.expect(wire.SYN, 1.0, "SYN from the testee")


@case("1.2.15", "with no answer, the testee gives up after 10 s", role="send", spec="4.2", slow=True,
      next=GIVE_UP, should="given up about 10 s after its first SYN (accepted: 8-13 s) and exited with a nonzero status")
def connect_timeout(t):
    """The suite never answers. The testee has to give up once its 10 s connect timeout expires
    and exit with a nonzero status. Accepted: between 8 and 13 s."""
    testee, server = connector(t)
    started = time.monotonic()
    count = 0
    status = None
    while status is None and time.monotonic() - started < 13.0:
        count += len(syns_within(server, 0.1))
        status = testee.wait(0)
    elapsed = time.monotonic() - started
    t.log(f"{count} SYNs received, testee {testee.describe_exit()} after {elapsed:.1f} s")
    t.check(status is not None, "the testee is still running after 13 s with no answer")
    t.check(status > 0, f"the testee {testee.describe_exit()} after {elapsed:.1f} s, expected a nonzero exit status",
            "giving up is a failure: exit with a nonzero status, so a script calling the program can tell (spec 4.2)")
    t.check(elapsed >= 8.0, f"the testee gave up after {elapsed:.1f} s, expected about 10 s",
            "keep resending for about 10 s in total, counted from the first SYN, before giving up (spec 4.2)")
