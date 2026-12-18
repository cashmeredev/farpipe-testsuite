"""Stage 8: path MTU. SPEC.org sections 3.3 and 11.

The cases are small steps in order: each one adds one behaviour to what the cases before it
already need. Every group tests one role. The receiver answers probes first; then the sender
answers them too, sends its own, searches for the size the path carries, uses that size for
DATA, and falls back when large packets stop getting through. A failure carries a "next:" hint
that names the smallest missing behaviour.
"""

import time

from .. import wire
from ..harness import Fail, next_step
from ..link import Link
from ..registry import case, group
from .s0_refresher import pattern
from .s2_stop_and_wait import FIN, SHORT, as_client, as_server, byte_order_note, receive_stream

GUIDE = "guide/8-path-mtu"
BEEJ = "https://beej.us/guide/bgnet/html/"
RFC8899 = "https://www.rfc-editor.org/rfc/rfc8899.html"
SENDTO = ("Beej's Guide 5.8: sendto() and recvfrom()", BEEJ + "#sendtorecv")
RECVFROM = ("Beej's Guide 9.18: recv(), recvfrom()", BEEJ + "#recvman")
SETSOCKOPT = ("Beej's Guide 9.20: setsockopt(), getsockopt()", BEEJ + "#setsockoptman")
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
PLPMTUD_INTRO = ("RFC 8899, section 1.3: Path MTU Discovery for Datagram Services", RFC8899 + "#section-1.3")
PROBE_PACKETS = ("RFC 8899, section 4.1: PLPMTU Probe Packets", RFC8899 + "#section-4.1")
CONFIRMATION = ("RFC 8899, section 4.2: Confirmation of Probed Packet Size", RFC8899 + "#section-4.2")
PROBE_SIZES = ("RFC 8899, section 5.3.2: Selection of Probe Sizes", RFC8899 + "#section-5.3.2")
SEARCH = ("RFC 8899, section 5.3: Search to Increase the PLPMTU", RFC8899 + "#section-5.3")
BLACK_HOLE = ("RFC 8899, section 4.3: Black Hole Detection and Reducing the PLPMTU", RFC8899 + "#section-4.3")

group("8", "Path MTU")
group("8.1", "Receiver: answering a PROBE", chapter=f"{GUIDE}/8.1-receiver-answering-a-probe.org",
      spec="3.3, 11", reading=[PLPMTUD_INTRO, RECVFROM, SENDTO])
group("8.2", "Sender: answering and sending probes", chapter=f"{GUIDE}/8.2-sender-sending-probes.org",
      spec="11", reading=[PROBE_PACKETS, CONFIRMATION, POLL])
group("8.3", "Sender: closing in on the path's size", chapter=f"{GUIDE}/8.3-sender-searching.org",
      spec="11", reading=[SEARCH, PROBE_SIZES])
group("8.4", "Sender: larger DATA packets", chapter=f"{GUIDE}/8.4-sender-larger-packets.org",
      spec="5, 11", reading=[CONFIRMATION, SETSOCKOPT])
group("8.5", "Sender: black holes", chapter=f"{GUIDE}/8.5-sender-black-holes.org",
      spec="7.3, 11", reading=[BLACK_HOLE])

MBIT = 1_000_000
ANSWER_WAIT = 0.2  # seconds the testee gets to answer a PROBE


# --- helpers -----------------------------------------------------------------

ANSWER_PROBE = ("answer every PROBE (type 5) with a PROBE_ACK (type 6): a 16-byte header with the connection's "
                "conn_id, sent back to the address the PROBE came from; read with room for 16 + 1456 bytes so a "
                "large PROBE arrives whole (spec 3.3, 11)")
PROBE_ACK_SHAPE = ("a PROBE_ACK is a bare 16-byte header: version 1, type 6, the connection's conn_id, the size in "
                   "seq, and 0 in flags, reserved, and txn; nothing follows the header (spec 2, 11)")
PROBE_ACK_SIZE = ("the PROBE_ACK's seq is the number of bytes that arrived after the PROBE's 16-byte header: the "
                  "length of the datagram minus 16 (spec 11)")


def probe(peer, claimed, actual=None, hint=ANSWER_PROBE):
    """Send a PROBE and return the PROBE_ACK that answers it, with `hint` as the next step when
    none comes."""
    actual = claimed if actual is None else actual
    start, problems = len(peer.packets), len(peer.problems)
    peer.endpoint.send(wire.header(wire.PROBE, peer.conn_id, seq=claimed) + bytes(actual))

    peer.pump(ANSWER_WAIT, lambda: any(pkt.type == wire.PROBE_ACK and pkt.conn_id == peer.conn_id
                                       for pkt in peer.packets[start:]))
    for pkt in peer.packets[start:]:
        if pkt.type == wire.PROBE_ACK and pkt.conn_id == peer.conn_id:
            return pkt
    peer.t.check_alive()
    for testee in peer.t.testees:
        if not testee.alive():
            raise Fail(f"the testee {testee.describe_exit()} when a PROBE with {actual} bytes arrived",
                       "a PROBE is an ordinary packet of the connection: the program keeps running and answers it "
                       "(spec 11)", "kept running and answered the PROBE with a PROBE_ACK")
    seen = [wire.describe(pkt.raw) for pkt in peer.packets[start:] if pkt.type not in (wire.PROBE, wire.ACK)]
    seen += peer.problems[problems:]
    other = f", only: {'; '.join(seen[:4])}" if seen else ""
    raise Fail(f"no PROBE_ACK within {ANSWER_WAIT * 1000:.0f} ms for a PROBE with {actual} bytes after the header"
               f"{other}", hint, f"answered the PROBE with {actual} bytes with a PROBE_ACK within 200 ms")


def listing(values, limit=12):
    """Numbers for a message; when there are more than `limit`, the first and the last few of
    them and how many there are."""
    values = [str(value) for value in values]
    if len(values) <= limit:
        return ", ".join(values)
    half = limit // 2
    return f"{', '.join(values[:half])}, ..., {', '.join(values[-half:])} ({len(values)} in all)"


def probes(peer):
    """The PROBEs the testee has sent so far."""
    return [pkt for pkt in peer.others if pkt.type == wire.PROBE]


def stay_open(peer):
    """ACK the testee's data but not its FIN, so the connection stays up."""
    peer.accept = lambda pkt: not pkt.flags & FIN


FIRST_PROBE = ("once the connection is open, start the search: send a PROBE (type 5), a 16-byte header with the "
               "size being tested in seq, followed by that many zero bytes (spec 11)")


def wait_probes(t, peer, count, timeout, what):
    """Wait until the testee has sent `count` PROBEs; fail with a hint for the usual reasons it hasn't."""
    if peer.pump(timeout, lambda: len(probes(peer)) >= count):
        return probes(peer)
    t.check_alive()
    got = len(probes(peer))
    if got == 0:
        raise Fail(f"no PROBE from the testee within {timeout:.0f} s of the handshake", FIRST_PROBE,
                   "sent a PROBE within 1 s of the handshake")
    sizes = listing(pkt.seq for pkt in probes(peer))
    raise Fail(f"only {got} PROBE{'s' if got != 1 else ''} arrived in {timeout:.0f} s {what} "
               f"(sizes: {sizes}), expected at least {count}")


# --- 8.1 receiver: answering a PROBE -----------------------------------------

@case("8.1.1", "a PROBE gets a PROBE_ACK", role="recv", spec="11", next=ANSWER_PROBE,
      should="answered a PROBE with 1300 bytes after the header with a packet of type PROBE_ACK within 200 ms")
def probe_answered(t):
    """After the handshake, the suite sends a PROBE: a header with seq=1300, followed by 1300 zero
    bytes. Within 200 ms a packet of type PROBE_ACK must come back. What it contains is checked in
    the next cases."""
    _, peer = as_client(t)
    probe(peer, 1300)


@case("8.1.2", "the PROBE_ACK is a bare header", role="recv", spec="2, 11", next=PROBE_ACK_SHAPE,
      should="sent a PROBE_ACK of exactly 16 bytes with version 1 and 0 in flags, reserved, and txn")
def probe_ack_shape(t):
    """The PROBE_ACK must be exactly 16 bytes long: a header and nothing after it. Its version is 1,
    and flags, the reserved byte, and txn are all 0. seq is checked in the next case."""
    _, peer = as_client(t)
    pkt = probe(peer, 1300)
    t.check(len(pkt.raw) == 16, f"the PROBE_ACK is {len(pkt.raw)} bytes long, expected 16",
            "a PROBE_ACK carries no padding and no body: send the 16-byte header and nothing after it (spec 11)")
    t.check(pkt.version == wire.VERSION, f"the PROBE_ACK has version={pkt.version}, expected {wire.VERSION}")
    t.check(pkt.flags == 0 and pkt.reserved == 0 and pkt.txn == 0,
            f"the PROBE_ACK has flags={pkt.flags} reserved={pkt.reserved} txn={pkt.txn}, expected 0 for all three",
            "a PROBE_ACK uses only seq: flags, reserved, and txn are 0 (spec 2, 11)")


@case("8.1.3", "the PROBE_ACK's seq is the size that arrived", role="recv", spec="11", next=PROBE_ACK_SIZE,
      should="put 1300 in the PROBE_ACK's seq, the number of bytes that arrived after the PROBE's header")
def probe_ack_size(t):
    """The suite sends a PROBE with 1300 bytes after the header. The PROBE_ACK's seq must be 1300."""
    _, peer = as_client(t)
    pkt = probe(peer, 1300)
    note = byte_order_note(pkt.seq, 1300)
    t.check(pkt.seq == 1300, f"the PROBE_ACK has seq={pkt.seq}, expected 1300{note}",
            "seq in the header goes in network byte order (big-endian), like every number (spec 2)" if note else None)


@case("8.1.4", "the PROBE_ACK reports what arrived, not what the header claims", role="recv", spec="11",
      next=PROBE_ACK_SIZE,
      should="answered a PROBE whose header says 1400 but which carries 1000 bytes with seq=1000 in the PROBE_ACK")
def probe_actual_size(t):
    """The suite sends a PROBE whose header says 1400 but which carries only 1000 bytes. The
    answer is about what made it through the path, so the PROBE_ACK must say 1000."""
    _, peer = as_client(t)
    pkt = probe(peer, 1400, actual=1000)
    t.check(pkt.seq == 1000, f"the PROBE_ACK has seq={pkt.seq}, expected 1000, the number of bytes that arrived",
            "don't repeat the seq of the PROBE: count the bytes that came after its header, which is the length "
            "the receive call returned minus 16 (spec 11)" if pkt.seq == 1400 else None)


@case("8.1.5", "every size from 1 to 1456 is answered", role="recv", spec="11",
      next="every PROBE gets an answer, from 1 byte after the header up to 1456; a datagram of 16 + 1456 bytes has "
           "to fit into the buffer you read with (spec 11)",
      should="answered PROBEs with 1, 1200, 1455, and 1456 bytes, each with a PROBE_ACK that reports its size")
def probe_sizes(t):
    """The suite probes with 1, 1200, 1455, and 1456 bytes. Each PROBE_ACK must report its size."""
    _, peer = as_client(t)
    for size in (1, 1200, 1455, 1456):
        pkt = probe(peer, size)
        t.check(pkt.seq == size, f"the PROBE_ACK for {size} bytes has seq={pkt.seq}")


# --- 8.2 sender: answering and sending probes --------------------------------

PROBE_AGAIN = ("a PROBE that gets no PROBE_ACK is sent again with the same size; the reference waits twice the "
               "round trip plus 2 ms, but at least 100 ms (spec 11)")
PROBE_WAIT = ("wait before sending a PROBE again: twice the round trip plus 2 ms, but at least 100 ms, so the "
              "answer has time to arrive (spec 11)")
PROBE_ACK_ENDS = ("read the PROBE_ACKs: one whose seq is the size being tested confirms that size, so the tries for "
                  "it stop (spec 11)")
SMALLER = ("after three unanswered tries the size counts as too large: try the midpoint between the largest size "
           "known to work (1200 to begin with) and the smallest size that failed (spec 11)")


@case("8.2.1", "the sender answers probes, too", role="send", spec="11", next=ANSWER_PROBE,
      should="answered a PROBE with 1300 bytes with a PROBE_ACK that says seq=1300, while waiting for its FIN to be ACKed")
def probe_sender(t):
    """Both sides of a connection probe, so both have to answer. While the testee waits for its
    FIN to be ACKed, the suite sends it a PROBE with 1300 bytes and expects a PROBE_ACK with
    seq=1300."""
    _, peer = as_server(t, SHORT)
    stay_open(peer)
    peer.pump(0.05)
    pkt = probe(peer, 1300)
    t.check(pkt.seq == 1300, f"the PROBE_ACK has seq={pkt.seq}, expected 1300", PROBE_ACK_SIZE)


@case("8.2.2", "after the handshake, the sender sends a PROBE", role="send", spec="11", next=FIRST_PROBE,
      should="sent a PROBE within 1 s of the handshake")
def probe_sent(t):
    """Right after the handshake the testee must send a packet of type PROBE, within 1 s. Its size
    and contents are checked in the next cases. The suite doesn't answer it."""
    _, peer = as_server(t, SHORT)
    stay_open(peer)
    wait_probes(t, peer, 1, 1.0, "after the handshake")


@case("8.2.3", "the PROBE's seq says its size, and that many zero bytes follow", role="send", spec="11",
      next="a PROBE carries the size being tested in seq and exactly that many bytes of zero padding after the "
           "header; flags and txn are 0 (spec 11)",
      should="sent a PROBE whose seq equals the number of zero bytes after its header, with 0 in flags and txn")
def probe_shape(t):
    """The first PROBE must carry exactly as many bytes after the header as its seq says, all of
    them zero, and 0 in txn and flags."""
    _, peer = as_server(t, SHORT)
    stay_open(peer)
    pkt = wait_probes(t, peer, 1, 1.0, "after the handshake")[0]
    t.check(len(pkt.payload) == pkt.seq, f"the PROBE says seq={pkt.seq} but carries {len(pkt.payload)} bytes")
    t.check(not any(pkt.payload), "the PROBE's padding isn't all zeros")
    t.check(pkt.txn == 0 and pkt.flags == 0, f"the PROBE has txn={pkt.txn} flags={pkt.flags}, expected 0 for both")


@case("8.2.4", "the first PROBE tries 1456 bytes", role="send", spec="11",
      next="the search starts with the largest size: what the local interface allows, at most 1456; on the loopback "
           "interface nothing smaller limits it, so the first PROBE tries 1456 (spec 11)",
      should="sent its first PROBE with seq=1456 and 1456 bytes of padding")
def probe_first(t):
    """On the loopback interface nothing limits the size, so the first PROBE must try the
    protocol's maximum: seq=1456, followed by 1456 bytes of zeros."""
    _, peer = as_server(t, SHORT)
    stay_open(peer)
    pkt = wait_probes(t, peer, 1, 1.0, "after the handshake")[0]
    t.check(pkt.seq == 1456, f"the first PROBE tries {pkt.seq} bytes, expected 1456")


@case("8.2.5", "a PROBE that gets no answer is sent again", role="send", spec="11", next=PROBE_AGAIN,
      should="sent the PROBE with 1456 bytes a second time when no PROBE_ACK came")
def probe_resent(t):
    """The suite answers no probes. Within 2 s a second PROBE must arrive, and it must try the same
    size as the first, 1456."""
    _, peer = as_server(t, SHORT)
    stay_open(peer)
    seen = wait_probes(t, peer, 2, 2.0, "without answers")
    t.check(seen[1].seq == seen[0].seq, f"the second PROBE tried {seen[1].seq} bytes after one unanswered PROBE with "
            f"{seen[0].seq}, expected the same size again")


@case("8.2.6", "the tries are at least 100 ms apart", role="send", spec="11", next=PROBE_WAIT,
      should="waited at least 100 ms (80 ms are accepted) between the unanswered PROBEs")
def probe_gap(t):
    """The suite answers no probes. The first three PROBEs must be at least 80 ms apart; the
    reference waits 100 ms."""
    _, peer = as_server(t, SHORT)
    stay_open(peer)
    seen = wait_probes(t, peer, 3, 2.0, "without answers")[:3]
    gaps = [(later.at - earlier.at) * 1000 for earlier, later in zip(seen, seen[1:])]
    t.check(min(gaps) >= 80, f"the PROBEs were {', '.join(f'{gap:.0f}' for gap in gaps)} ms apart, expected 100 ms or more")


@case("8.2.7", "a PROBE_ACK ends the tries for that size", role="send", spec="11", next=PROBE_ACK_ENDS,
      should="stopped sending PROBEs with 1456 bytes once a PROBE_ACK had confirmed 1456")
def probe_ack_stops(t):
    """The suite answers every probe. Once the PROBE with 1456 bytes is confirmed, that size may
    not be probed again: the suite watches for 600 ms."""
    _, peer = as_server(t, SHORT)
    stay_open(peer)
    peer.answer_probes = True
    wait_probes(t, peer, 1, 1.0, "after the handshake")
    peer.pump(0.6)
    t.check_alive()
    confirmed = [size for _, size in peer.confirmed]
    t.check(len(confirmed) == len(set(confirmed)),
            f"confirmed sizes were probed again: {listing(confirmed)}")


@case("8.2.8", "after three unanswered tries, a smaller size", role="send", spec="11", next=SMALLER,
      should="tried 1456 three times without an answer and then gone on with a smaller size")
def probe_retries(t):
    """The suite answers no probes. The first three PROBEs must all try 1456 bytes. The fourth must
    try something smaller."""
    _, peer = as_server(t, SHORT)
    stay_open(peer)
    seen = wait_probes(t, peer, 4, 2.0, "without answers")[:4]
    sizes = [pkt.seq for pkt in seen]
    t.check(sizes[:3] == [1456] * 3, f"the first PROBEs tried {listing(sizes)} bytes, expected 1456 three times",
            "a size counts as too large only after three tries without an answer: send the same PROBE three "
            "times before going smaller (spec 11)")
    t.check(sizes[3] < 1456, f"after three unanswered PROBEs with 1456 bytes, the next one tried {sizes[3]}")


# --- 8.3 sender: closing in on the path's size --------------------------------

PATH = 1300  # the largest PROBE the suite's path carries in 8.3


def hold_open(t):
    """Start the sender with more data than fits under a limit of 1024, ACK everything it sends,
    and never raise the limit. The connection stays open with nothing unACKed, so no
    retransmission timeout fires while the search runs."""
    _, peer = as_server(t, pattern(1100 * 1200, seed=4))
    peer.limit = 1024
    return peer


def path_of(size):
    """A path that carries PROBEs up to PATH bytes."""
    return size <= PATH


def best_confirmed(peer):
    return max((size for _, size in peer.confirmed), default=0)


def sizes_tried(peer):
    return listing(pkt.seq for pkt in probes(peer)) or "none"


@case("8.3.1", "a size the path carries gets confirmed", role="send", spec="11", next=SMALLER,
      should="kept going smaller after unanswered sizes until a PROBE of at most 1300 bytes was confirmed, within 4 s")
def probe_confirmed(t):
    """The suite plays a path that carries 1300 bytes: it answers probes up to that size and
    ignores larger ones. Within 4 s some PROBE must get through and be confirmed. In this group
    the suite ACKs everything but holds its limit at 1024, so the connection stays open while
    the search runs."""
    peer = hold_open(t)
    peer.answer_probes = path_of
    if not peer.pump(4.0, lambda: peer.confirmed):
        t.check_alive()
        raise Fail(f"no PROBE the path carries was sent within 4 s, sizes tried: {sizes_tried(peer)}")


@case("8.3.2", "the search gets within 8 bytes of what the path carries", role="send", spec="11",
      next="after a size is confirmed, try the midpoint between it and the smallest size that failed, and go on "
           "like that until the two are less than 8 bytes apart (spec 11)",
      should="confirmed a size between 1293 and 1300 within 4 s, on a path that carries 1300 bytes")
def probe_closes_in(t):
    """The path carries 1300 bytes again. Within 4 s the testee must have confirmed a size
    between 1293 and 1300: after each answer it tries a larger size again, halfway to the
    smallest one that failed."""
    peer = hold_open(t)
    peer.answer_probes = path_of
    if not peer.pump(4.0, lambda: best_confirmed(peer) >= PATH - 7):
        t.check_alive()
        raise Fail(f"the largest size confirmed after 4 s was {best_confirmed(peer)}, expected the search to get "
                   f"within 8 bytes of {PATH}; sizes tried: {sizes_tried(peer)}")
    t.log(f"sizes tried: {sizes_tried(peer)}")


@case("8.3.3", "the search comes to an end", role="send", spec="11",
      next="stop searching once the largest size that worked and the smallest that failed are less than 8 bytes "
           "apart, and never probe a size that is already confirmed (spec 11)",
      should="stopped sending PROBEs within 4 s, without probing a confirmed size a second time")
def probe_search(t):
    """The path carries 1300 bytes. Within 4 s the search must be over, meaning half a second
    without a new PROBE. By then a size between 1293 and 1300 must have been confirmed, and no
    confirmed size may have been probed twice."""
    peer = hold_open(t)
    peer.answer_probes = path_of

    def settled():
        seen = probes(peer)
        return bool(seen) and time.monotonic() - seen[-1].at > 0.5

    if not peer.pump(4.0, settled):
        t.check_alive()
        raise Fail(f"the search isn't over after 4 s, sizes tried so far: {sizes_tried(peer)}")
    t.log(f"sizes tried: {sizes_tried(peer)}")
    best = best_confirmed(peer)
    t.check(best >= PATH - 7, f"the largest size confirmed was {best}, expected the search to get within 8 bytes of {PATH}",
            "keep searching until the largest size that worked and the smallest that failed are less than 8 bytes "
            "apart (spec 11)")
    confirmed = [size for _, size in peer.confirmed]
    t.check(len(confirmed) == len(set(confirmed)), f"confirmed sizes were probed again: {listing(confirmed)}",
            "a confirmed size is never probed again: the next PROBE lies between it and the smallest size that "
            "failed (spec 11)")


# --- 8.4 sender: larger DATA packets ------------------------------------------

def full_packets(peer, last):
    """Payload sizes of the last `last` DATA packets that could have been full: first copies,
    without the FIN and without the short packet at the end of the stream."""
    seen, sizes = set(), []
    final = max(pkt.seq for pkt in peer.data if not pkt.flags & FIN)
    for pkt in peer.data:
        if pkt.seq in seen or pkt.flags & FIN or pkt.seq == final:
            continue
        seen.add(pkt.seq)
        sizes.append(len(pkt.payload))
    return sizes[-last:]


USE_CONFIRMED = ("once a PROBE_ACK has confirmed a size, new DATA packets may carry up to that many bytes; packets "
                 "already cut may keep their size (spec 5, 11)")


@case("8.4.1", "DATA packets grow once a size is confirmed", role="send", spec="5, 11", next=USE_CONFIRMED,
      should="cut the later packets of a 3 MB stream to the confirmed size of 1456 bytes, and none larger")
def data_grows(t):
    """The suite answers every probe, so 1456 bytes get confirmed right away. Packets that were
    cut before that stay at 1200 bytes. But the stream is 3 MB long, and by its end the packets
    must be full size: of the last 300, at least half must carry 1449 bytes or more, and none
    more than 1456."""
    data = pattern(3_000_000)
    _, peer = as_server(t, data)
    peer.answer_probes = True
    with next_step("a 3 MB stream has to arrive complete within 10 s while probes are answered (spec 5, 11)",
                   "sent the whole 3 MB stream within 10 s"):
        receive_stream(t, peer, data, 10.0)
    sizes = full_packets(peer, 300)
    large = sum(1 for size in sizes if size >= 1449)
    t.log(f"of the last {len(sizes)} full packets, {large} carry 1449 bytes or more")
    t.check(max(len(pkt.payload) for pkt in peer.data) <= 1456, "a DATA packet carries more than 1456 bytes",
            "a DATA packet never carries more than 1456 bytes, whatever was confirmed (spec 5)")
    t.check(large >= len(sizes) / 2, f"only {large} of the last {len(sizes)} packets carry 1449 bytes or more, although 1456 was confirmed")


@case("8.4.2", "DATA packets never outgrow what was confirmed", role="send", spec="5, 11",
      next=USE_CONFIRMED,
      should="kept every DATA packet within the largest size confirmed before it was sent, and grown the packets to near 1300 by the end")
def data_within_confirmed(t):
    """The path carries 1300 bytes again, and this time a 3 MB stream runs across a 4 Mbit/s link
    while the search is going on. No DATA packet may carry more than the largest size confirmed
    before it arrived, or more than 1200 while nothing is confirmed. By the end the packets must
    have grown: of the last 300, at least half must carry 1293 bytes or more."""
    data = pattern(3_000_000, seed=1)
    _, peer = as_server(t, data, delay=0.04)
    Link(peer, 4 * MBIT, 0.04)
    peer.answer_probes = path_of
    with next_step("a 3 MB stream has to arrive complete within 15 s over a 4 Mbit/s link (spec 5, 11)",
                   "sent the whole 3 MB stream within 15 s"):
        receive_stream(t, peer, data, 15.0)
    for pkt in peer.data:
        allowed = max([1200] + [size for at, size in peer.confirmed if at <= getattr(pkt, "reached_link", pkt.at)])
        t.check(len(pkt.payload) <= allowed,
                f"DATA seq={pkt.seq} carries {len(pkt.payload)} bytes, but the largest size confirmed by then was {allowed}",
                "a size counts only once its PROBE_ACK has arrived: until then DATA packets stay at the largest size "
                "already confirmed, 1200 to begin with; a size being probed or one that failed is never used "
                "(spec 5, 11)")
    sizes = full_packets(peer, 300)
    large = sum(1 for size in sizes if size >= PATH - 7)
    t.log(f"of the last {len(sizes)} full packets, {large} carry {PATH - 7} bytes or more")
    t.check(large >= len(sizes) / 2,
            f"only {large} of the last {len(sizes)} packets carry {PATH - 7} bytes or more, although a size near {PATH} was confirmed")


# --- 8.5 sender: black holes --------------------------------------------------

FALL_BACK = ("when three retransmission timeouts occur in a row while DATA packets are larger than 1200 bytes, "
             "fall back to 1200: cut new packets to 1200 bytes from then on (spec 11)")
STOP_PROBING = ("after falling back to 1200 because of a black hole, stop probing: a path that swallowed large "
                "packets without a word can't be trusted to tell the truth about them (spec 11)")


def black_hole(t, seed, answer_during_hole):
    """Send a 4 MB stream; once the first DATA packet above 1200 bytes shows up, every DATA packet
    above 1200 bytes vanishes for 2 s. Returns (peer, hole), where hole[0] is when it began."""
    data = pattern(4_000_000, seed=seed)
    _, peer = as_server(t, data)
    hole = []

    def answer(size):
        return answer_during_hole or not hole or size <= 1200

    def accept(pkt):
        if len(pkt.payload) <= 1200:
            return True
        if not hole:
            hole.append(pkt.at)
            t.log("the path stops carrying DATA packets above 1200 bytes")
        if pkt.at - hole[0] < 2.0:
            return None
        if len(hole) == 1:
            hole.append(pkt.at)
            t.log("large packets get through again")
        return True

    peer.answer_probes = answer
    peer.accept = accept
    with next_step("a 4 MB stream has to arrive complete within 15 s, even though large packets vanish for 2 s "
                   "on the way (spec 7.3, 11)", "sent the whole 4 MB stream within 15 s"):
        receive_stream(t, peer, data, 15.0)
    t.check(hole, "no DATA packet above 1200 bytes ever arrived, although 1456 was confirmed", USE_CONFIRMED)
    return peer, hole


@case("8.5.1", "when large packets stop getting through, the sender falls back to 1200", role="send",
      spec="7.3, 11", next=FALL_BACK,
      should="cut new packets to 1200 bytes after large packets had been vanishing for a while")
def black_hole_fallback(t):
    """The suite confirms 1456 bytes. Then, as soon as the first DATA packet above 1200 bytes
    shows up, the path changes without a word: for 2 s every DATA packet above 1200 bytes
    vanishes, and PROBEs above 1200 bytes go unanswered from then on. After three timeouts in a
    row the testee has to conclude that large packets no longer fit and cut new packets to 1200
    bytes. After the 2 s the suite lets large DATA packets through again, and the 4 MB stream must
    complete within 15 s. Packets that were already cut may keep their size, but the last 300 of
    the stream must carry 1200 bytes or less."""
    peer, _ = black_hole(t, seed=2, answer_during_hole=False)
    sizes = full_packets(peer, 300)
    t.log(f"the last {len(sizes)} full packets carry between {min(sizes)} and {max(sizes)} bytes")
    t.check(max(sizes) <= 1200, f"at the end of the stream packets still carry {max(sizes)} bytes, although large "
            "packets had been vanishing for 2 s")


@case("8.5.2", "after falling back, the sender stops probing", role="send", spec="11", next=STOP_PROBING,
      should="sent no PROBE once it had fallen back to 1200, and kept new packets at 1200 bytes")
def black_hole_no_probes(t):
    """The same black hole as in 8.5.1, except that the suite goes on answering every PROBE,
    whatever its size. A testee that keeps probing after the fallback would confirm 1456 again
    and send large packets into the hole. So no PROBE may arrive once the fallback has happened
    (more than 2.5 s after the hole began), and the last 300 packets of the stream must carry
    1200 bytes or less."""
    peer, hole = black_hole(t, seed=2, answer_during_hole=True)
    stray = [pkt for pkt in probes(peer) if pkt.at > hole[0] + 2.5]
    t.check(not stray, f"{len(stray)} PROBE{'s' if len(stray) != 1 else ''} arrived after the fallback, expected probing to stop")
    sizes = full_packets(peer, 300)
    t.log(f"the last {len(sizes)} full packets carry between {min(sizes)} and {max(sizes)} bytes")
    t.check(max(sizes) <= 1200, f"at the end of the stream packets still carry {max(sizes)} bytes, although large "
            "packets had been vanishing for 2 s", STOP_PROBING)
