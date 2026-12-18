"""Stage 5: flow control and closing. SPEC.org sections 2.1, 3.2, 4.3, 5, 8, 9, and 10.

The cases are small steps in order: each one adds one behaviour to what the cases before it
already need. Every group tests one role. The topics come in this order: the receiver's limit,
the sender's limit, the LIMITED flag and the growing window, closing (receiver, then sender),
packets that have to be ignored (sender, then receiver), and last the slow keepalive and idle
timeout cases. A failure carries a "next:" hint that names the smallest missing behaviour.
"""

import random
import struct
import time

from .. import wire
from ..harness import Fail, next_step
from ..registry import case, group
from .s0_refresher import pattern
from .s2_stop_and_wait import (ACK_WAIT, FIN, SHORT, as_client, as_server, deliver, expect_exit,
                               expect_output, receive_stream)

GUIDE = "guide/5-flow-control-and-closing"
BEEJ = "https://beej.us/guide/bgnet/html/"
RFC9293 = "https://www.rfc-editor.org/rfc/rfc9293.html"
TCP_WINDOW = ("RFC 9293 3.8.6: Managing the Window (how TCP does flow control)", RFC9293 + "#section-3.8.6")
TCP_SENDER_WINDOW = ("RFC 9293 3.8.6.2.1: Sender's Algorithm, When to Send Data", RFC9293 + "#section-3.8.6.2.1")
TCP_WINDOW_UPDATE = ("RFC 9293 3.8.6.2.2: Receiver's Algorithm, When to Send a Window Update",
                     RFC9293 + "#section-3.8.6.2.2")
TCP_CLOSE = ("RFC 9293 3.6: Closing a Connection (how TCP does it)", RFC9293 + "#section-3.6")
TCP_KEEPALIVE = ("RFC 9293 3.8.4: TCP Keep-Alives", RFC9293 + "#section-3.8.4")
SHUTDOWN = ("Beej's Guide 5.9: close() and shutdown()", BEEJ + "#close-and-shutdownget-outta-my-face")
RECVFROM = ("Beej's Guide 9.18: recv(), recvfrom()", BEEJ + "#recvman")
ENCAPSULATION = ("Beej's Guide 7.6: Son of Data Encapsulation", BEEJ + "#sonofdataencap")
SERIALIZATION = ("Beej's Guide 7.5: Serialization, how to pack data", BEEJ + "#serialization")
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
POLL_MAN = ("Beej's Guide 9.17: poll()", BEEJ + "#pollman")

group("5", "Flow control and closing")
group("5.1", "Receiver: moving the limit", chapter=f"{GUIDE}/5.1-receiver-moving-the-limit.org",
      spec="8", reading=[TCP_WINDOW, TCP_WINDOW_UPDATE])
group("5.2", "Sender: staying below the limit", chapter=f"{GUIDE}/5.2-sender-staying-below-the-limit.org",
      spec="5, 8", reading=[TCP_WINDOW, TCP_SENDER_WINDOW])
group("5.3", "Sender: the LIMITED flag", chapter=f"{GUIDE}/5.3-sender-the-limited-flag.org",
      spec="2, 8", reading=[TCP_SENDER_WINDOW])
group("5.4", "Receiver: growing the window", chapter=f"{GUIDE}/5.4-receiver-growing-the-window.org",
      spec="6.1, 8", reading=[TCP_WINDOW, TCP_WINDOW_UPDATE])
group("5.5", "Receiver: closing its own direction", chapter=f"{GUIDE}/5.5-receiver-closing.org",
      spec="9", reading=[SHUTDOWN, TCP_CLOSE])
group("5.6", "Sender: receiving while sending", chapter=f"{GUIDE}/5.6-sender-receiving-while-sending.org",
      spec="6, 9", reading=[SHUTDOWN, TCP_CLOSE])
group("5.7", "Sender: ACKs that can't be right", chapter=f"{GUIDE}/5.7-sender-bogus-acks.org",
      spec="2.1, 3.2, 5", reading=[RECVFROM, SERIALIZATION])
group("5.8", "Receiver: stray and malformed packets", chapter=f"{GUIDE}/5.8-receiver-stray-packets.org",
      spec="2.1, 4.3", reading=[RECVFROM, ENCAPSULATION])
group("5.9", "Receiver: keepalive and idle timeout", chapter=f"{GUIDE}/5.9-receiver-keepalive-and-idle-timeout.org",
      spec="10", reading=[POLL, POLL_MAN, TCP_KEEPALIVE])
group("5.10", "Sender: idle timeout", chapter=f"{GUIDE}/5.10-sender-idle-timeout.org",
      spec="10", reading=[POLL, POLL_MAN, TCP_KEEPALIVE])

LIMITED = wire.FLAG_LIMITED
PACKET = 1200


def line(seq):
    return b"%04d\n" % seq


# --- the suite as a sender into the testee's window ---------------------------

LIMIT_MOVES = ("announce in every ACK a limit of the first packet the application hasn't read yet plus the window "
               "(1024 packets for now), so the limit moves forward as the stream is read; when it moves without new "
               "data arriving, send an ACK anyway so a waiting sender finds out (spec 8)")
LIMIT_MOVES_SHOULD = "moved the limit forward in its ACKs as the stream was read, so the suite could keep sending"


def pour(t, peer, count, payload=line, timeout=10.0, first=0, partial=False):
    """Send packets first..count-1 through the testee's window the way a proper sender would:
    never past the limit it announced, resending what its ACKs show as missing. Returns the next
    seq to send. With `partial`, running out of time is not a failure."""
    next_seq = first
    deadline = time.monotonic() + timeout
    stalled_since = time.monotonic()
    while peer.acked < count:
        burst = 0
        while next_seq < count and next_seq < peer.their_limit:
            peer.send_data(next_seq, payload(next_seq))
            next_seq += 1
            burst += 1
            if burst % 32 == 0:
                peer.pump(0.001)
        before = (peer.acked, peer.their_limit)
        if peer.pump(0.05, lambda: (peer.acked, peer.their_limit) != before):
            stalled_since = time.monotonic()
        elif time.monotonic() - stalled_since > 0.3:
            last = peer.acks[-1] if peer.acks else None
            for seq in range(peer.acked, next_seq):
                if last is None or not last.has(seq):
                    peer.send_data(seq, payload(seq))
            stalled_since = time.monotonic()
        if time.monotonic() > deadline:
            if partial:
                break
            t.check_alive()
            stuck = peer.acked >= peer.their_limit
            raise Fail(f"after {timeout:.0f} s the testee has ACKed {peer.acked} of {count} packets "
                       f"and its limit is {peer.their_limit}"
                       + (", so the suite may not send anything more" if stuck else ""),
                       LIMIT_MOVES if stuck else None, LIMIT_MOVES_SHOULD if stuck else None)
    return next_seq


def finish(t, testee, peer, fin_seq, expected):
    """Send the FIN until it's ACKed, then check the exit status and stdout."""
    deadline = time.monotonic() + 3.0
    with next_step("a packet with the FIN flag is a DATA packet like the others: store it and ACK it (spec 9)",
                   f"ACKed the FIN on seq {fin_seq} with cum={fin_seq + 1}"):
        while peer.acked <= fin_seq:
            peer.send_data(fin_seq, b"", FIN)
            peer.pump(0.1, lambda: peer.acked > fin_seq)
            if time.monotonic() > deadline:
                t.check_alive()
                raise Fail(f"the FIN on seq={fin_seq} was sent repeatedly for 3 s and never ACKed")
    expect_exit(t, testee, peer)
    expect_output(t, testee, expected)


# --- 5.1 receiver: moving the limit ------------------------------------------

@case("5.1.1", "after 1024 packets have been read, the limit is at least 2048", role="recv", spec="8",
      next=LIMIT_MOVES,
      should="announced a limit of at least 2048 once all 1024 packets of the first window had arrived and been read")
def limit_moves(t):
    """The suite sends seq 0 through 1023, a whole window, and never goes past the limit the
    testee announced. Once all 1024 packets are ACKed and the application has had a moment to read
    them, an ACK must announce a limit of at least 2048: 1024 packets read plus the window of
    1024. If the limit doesn't move, the suite can never send again."""
    _, peer = as_client(t)
    pour(t, peer, 1024, timeout=5.0)
    if not peer.pump(0.5, lambda: peer.their_limit >= 2048):
        t.check_alive()
        raise Fail(f"all 1024 packets are ACKed, but the highest limit announced is {peer.their_limit}, "
                   "expected at least 2048")


LIMIT_SANE = ("the limit is the first packet not yet read plus the window: it never moves backward, never falls "
              "below cum, and, while no packet has asked for a bigger window, stays within 1024 of cum (spec 8)")


@case("5.1.2", "the limit only moves forward and stays within one window of cum", role="recv", spec="8",
      next=LIMIT_SANE,
      should="announced in every ACK a limit no lower than before, not below cum, and at most 1024 past cum")
def limit_sane(t):
    """Across a 3000-packet transfer, the suite checks every ACK. The limit may never be lower than
    in an earlier ACK, never below cum, and, since no packet asked for a bigger window, never more
    than 1024 past cum."""
    _, peer = as_client(t)
    pour(t, peer, 3000)
    highest = 0
    for ack in peer.acks:
        t.check(ack.limit >= highest, f"the limit went from {highest} back to {ack.limit}",
                "the limit only moves forward: once announced, it is never taken back, even if the computation "
                "would give a smaller number (spec 8)")
        highest = ack.limit
        t.check(ack.limit >= ack.cum, f"an ACK has limit={ack.limit} below its cum={ack.cum}",
                "the limit counts from the first packet not yet read, and that is never past cum: limit is at "
                "least cum (spec 8)")
        t.check(ack.limit <= ack.cum + 1024,
                f"an ACK has limit={ack.limit} with cum={ack.cum}: more than 1024 packets, although nothing asked "
                "for a bigger window",
                "the window starts at 1024 packets and only grows when a packet with the LIMITED flag asks for it, "
                "so the limit is at most cum + 1024 here (spec 8)")


@case("5.1.3", "5000 packets flow through a window of 1024 within 2 s", role="recv", spec="8", next=LIMIT_MOVES,
      should="kept the limit moving fast enough for 5000 packets to arrive within 2 s, then written all of them to stdout")
def window_slides(t):
    """The suite sends 5000 packets and never goes past the limit the testee announced. That only
    works if the limit moves forward as the application reads and the ACKs carry the new value.
    The stream must be through within 2 s and stdout must match."""
    testee, peer = as_client(t)
    pour(t, peer, 5000, timeout=2.0)
    finish(t, testee, peer, 5000, b"".join(line(seq) for seq in range(5000)))


# --- 5.2 sender: staying below the limit -------------------------------------

STOP_AT_LIMIT = ("read the limit from every ACK and send a packet for the first time only while its seq is before "
                 "that limit; until the first ACK arrives the limit is 1024 (spec 5, 8)")
LIMIT_RESUME = ("keep taking the limit from the ACKs: when an ACK raises it, send the packets that now fit below it "
                "(spec 8)")
LIMIT_FORWARD = ("the limit only moves forward: keep the highest limit seen so far and ignore an ACK whose limit "
                 "is lower (spec 8)")


def first_window(t, peer, why):
    """Act as a receiver that ACKs everything until cum reaches 1024."""
    with next_step("send packets one after the other without waiting for each ACK, as long as their seq is "
                   "before the limit (spec 5, 8)", "sent the first 1024 packets within 8 s"):
        if not peer.pump(8.0, lambda: peer.cum >= 1024):
            peer.check_problems()
            t.check_alive()
            raise Fail(f"the first 1024 packets didn't arrive within 8 s{why}: {peer.progress()}")


def top_seq(peer):
    return max((pkt.seq for pkt in peer.data), default=-1)


@case("5.2.1", "the sender stops at the limit", role="send", spec="8", next=STOP_AT_LIMIT,
      should="sent nothing with seq 1024 or higher while every ACK announced limit=1024")
def stops_at_limit(t):
    """The testee has 1100 packets' worth of data. The suite ACKs everything but keeps announcing
    limit=1024, like a receiver whose application has stopped reading. Once seq 1023 has been
    ACKed, the suite watches for half a second: no packet with seq 1024 or higher may arrive."""
    data = pattern(1100 * PACKET)
    _, peer = as_server(t, data)
    peer.limit = 1024
    first_window(t, peer, "")
    peer.pump(0.5)
    t.check(top_seq(peer) < 1024, f"seq={top_seq(peer)} arrived although the limit was 1024")


@case("5.2.2", "when the limit moves, the rest of the stream follows", role="send", spec="8", next=LIMIT_RESUME,
      should="sent the rest of the stream once an ACK raised the limit past 1024")
def resumes_at_limit(t):
    """The same start as 5.2.1: 1100 packets, limit held at 1024 until seq 1023 is ACKed. Then the
    suite raises the limit to cum + 1024 and sends one ACK that says so. The rest of the stream
    must follow within 5 s."""
    data = pattern(1100 * PACKET)
    _, peer = as_server(t, data)
    peer.limit = 1024
    first_window(t, peer, "")
    peer.pump(0.1)
    with next_step(STOP_AT_LIMIT, "sent nothing with seq 1024 or higher while every ACK announced limit=1024"):
        t.check(top_seq(peer) < 1024, f"seq={top_seq(peer)} arrived although the limit was 1024")
    peer.limit = None
    t.log("the suite raises its limit")
    peer.send_ack()
    receive_stream(t, peer, data, 5.0)


@case("5.2.3", "a limit that moves backward is ignored", role="send", spec="8", next=LIMIT_FORWARD,
      should="kept sending up to seq 2047 after ACKs announced the lower limit 1500, and stopped there")
def limit_backward(t):
    """The suite first announces limit=2048. After 100 packets its ACKs say limit=1500 instead,
    which a reordered old ACK could do as well. The limit only ever moves forward, so the testee
    must keep going until seq 2047, and stop there. Then the suite raises the limit and the rest
    of the stream must follow."""
    data = pattern(2100 * PACKET, seed=1)
    _, peer = as_server(t, data)
    peer.limit = 2048

    def ack():
        peer.limit = 2048 if peer.cum < 100 else 1500
        peer.send_ack()

    peer.on_kept = ack
    if not peer.pump(10.0, lambda: peer.cum >= 2048):
        peer.check_problems()
        t.check_alive()
        raise Fail(f"the testee stopped before seq 2047 after a lower limit showed up: {peer.progress()}")
    peer.pump(0.3)
    t.check(top_seq(peer) < 2048, f"seq={top_seq(peer)} arrived although the limit never went past 2048",
            STOP_AT_LIMIT)
    peer.limit = None
    peer.on_kept = peer.send_ack
    peer.send_ack()
    with next_step(LIMIT_RESUME, "sent the rest of the stream once an ACK raised the limit past 2048"):
        receive_stream(t, peer, data, 5.0)


# --- 5.3 sender: the LIMITED flag --------------------------------------------

LIMITED_SET = ("when a packet is the last one the limit allows (seq + 1 = limit) and more is waiting to be sent, "
               "set the LIMITED flag (value 2) on it; on every other packet that flag stays off (spec 2, 8)")


@case("5.3.1", "the last packet the limit allows is marked LIMITED", role="send", spec="8", next=LIMITED_SET,
      should="set the LIMITED flag on seq 1023, the last packet below limit=1024 with more data waiting, and on no other packet")
def limited_set(t):
    """Same setup as 5.2.1: 1100 packets to send, limit held at 1024. The packet with seq 1023 is
    the last one the limit allows and there's more waiting behind it, so it must carry the
    LIMITED flag. No other packet may."""
    data = pattern(1100 * PACKET, seed=2)
    _, peer = as_server(t, data)
    peer.limit = 1024
    first_window(t, peer, "")
    flagged = sorted({pkt.seq for pkt in peer.data if pkt.flags & LIMITED})
    t.check(flagged, "no packet carries the LIMITED flag, expected it on seq 1023")
    t.check(flagged == [1023], f"LIMITED was set on seq {', '.join(map(str, flagged[:8]))}"
            f"{' and more' if len(flagged) > 8 else ''}, expected only seq 1023")


@case("5.3.2", "no LIMITED flag when nothing is waiting behind the packet", role="send", spec="8",
      next=("LIMITED asks for a bigger window, so it only goes on the last packet the limit allows when there is "
            "more to send after it; a stream that ends right at the limit isn't held back (spec 8)"),
      should="sent no packet with the LIMITED flag, because the stream with its FIN ended exactly at the limit")
def limited_not_set(t):
    """The stream is 1023 full packets long, so with its FIN it fits the limit of 1024 exactly.
    The sender reaches the limit but isn't held back by it. No packet may carry the LIMITED
    flag."""
    data = pattern(1023 * PACKET, seed=3)
    _, peer = as_server(t, data)
    peer.limit = 1024
    with next_step(STOP_AT_LIMIT, "sent the whole stream of 1023 packets and the FIN within 8 s"):
        receive_stream(t, peer, data, 8.0)
    flagged = sorted({pkt.seq for pkt in peer.data if pkt.flags & LIMITED})
    t.check(not flagged, f"LIMITED was set on seq {', '.join(map(str, flagged[:8]))}, but the stream ended at the limit")


# --- 5.4 receiver: growing the window ----------------------------------------

GROW = ("a DATA packet with the LIMITED flag says the sender is held back by your limit: if the application keeps "
        "up with reading, double the window and send an ACK with the new limit right away (spec 8)")
GROW_STORE = ("after the window has grown, the receiver must really have room for it: a packet below the new limit "
              "is stored and ACKed, not dropped as if the old limit still applied (spec 6.1, 8)")


def grown_window(t, peer):
    """Fill the first window up to seq 1022, then send seq 1023 with LIMITED and wait for the
    limit to grow by 1024. Returns the limit before."""
    pour(t, peer, 1023)
    peer.pump(0.15)
    before = peer.their_limit
    peer.send_data(1023, line(1023), LIMITED)
    with next_step(GROW, "announced a limit at least 1024 higher within 300 ms of a packet with the LIMITED flag"):
        if not peer.pump(0.3, lambda: peer.their_limit >= before + 1024):
            t.check_alive()
            raise Fail(f"the limit went from {before} to {peer.their_limit} after a LIMITED packet, expected at "
                       f"least {before + 1024}")
    return before


@case("5.4.1", "a LIMITED packet doubles the receiver's window", role="recv", spec="8", next=GROW,
      should="announced a limit at least 1024 higher within 300 ms of a packet with the LIMITED flag")
def window_grows(t):
    """The suite sends seq 0 through 1022, gives the application a moment to read them, and then
    sends seq 1023 with the LIMITED flag. Within 300 ms an ACK must announce a limit at least 1024
    higher than before."""
    _, peer = as_client(t)
    grown_window(t, peer)


@case("5.4.2", "the grown window really has room", role="recv", spec="6.1, 8", next=GROW_STORE,
      should="stored and ACKed the packet just below the new, larger limit")
def window_has_room(t):
    """The same start as 5.4.1. Once the limit has grown, the suite sends the last packet the new
    limit allows, far ahead of everything else. The ACK must show it as received in its bitmap."""
    _, peer = as_client(t)
    grown_window(t, peer)
    far = peer.their_limit - 1
    t.log(f"the testee announced limit={peer.their_limit}")
    peer.send_data(far, line(far))
    peer.wait_ack(f"ACK that shows seq={far} as received", ACK_WAIT, lambda ack: ack.has(far))


# --- 5.5 receiver: closing its own direction ---------------------------------

OWN_FIN = ("each direction ends on its own: once the incoming stream has ended, the receiver has nothing to send, "
           "so it ends its own stream with a DATA packet on seq 0 with the FIN flag and no payload (spec 9)")
WAIT_OWN_FIN = ("a side that closes waits until its own FIN is ACKed before it exits; until then it keeps reading "
                "packets (spec 9)")
RESEND_OWN_FIN = ("the FIN is resent like any DATA packet that isn't ACKed, until an ACK covers it; then exit with "
                  "status 0 (spec 9)")
LINGER = ("after the last ACK, linger briefly and keep answering: a FIN that comes again means your ACK for it was "
          "lost, and it gets another ACK. Leave once the peer has been quiet for two round trips (spec 9)")


def send_and_fin(peer):
    deliver(peer, 0, b"hello\n")
    deliver(peer, 1, b"", FIN)


def wait_own_fin(t, testee, peer):
    """Wait for the testee's FIN, with a hint for a testee that leaves without one."""
    with next_step(OWN_FIN, "sent a FIN of its own, on seq 0 with no payload, within 2 s of the end of the incoming stream"):
        peer.pump(2.0, lambda: any(pkt.flags & FIN for pkt in peer.data) or not testee.alive())
        fins = [pkt for pkt in peer.data if pkt.flags & FIN]
        if not fins:
            if not testee.alive():
                raise Fail(f"the testee {testee.describe_exit()} after the incoming stream ended, without sending a "
                           "FIN of its own")
            raise Fail("no FIN from the testee within 2 s of the end of the incoming stream")
        return fins[0]


@case("5.5.1", "the receiver ends its own direction with a FIN", role="recv", spec="9", next=OWN_FIN,
      should="sent a DATA packet with seq 0, the FIN flag, and no payload within 2 s of the end of the incoming stream")
def receiver_fin(t):
    """Each direction of a connection ends on its own. After the suite's stream is complete, the
    testee has nothing to send, so its stream is a FIN and nothing else: a DATA packet with seq
    0, the FIN flag, and no payload must arrive within 2 s."""
    testee, peer = as_client(t)
    send_and_fin(peer)
    pkt = wait_own_fin(t, testee, peer)
    t.check(pkt.seq == 0 and not pkt.payload,
            f"expected an empty FIN on seq 0, got seq={pkt.seq} flags={pkt.flags} with {len(pkt.payload)} bytes")


@case("5.5.2", "after its FIN is ACKed, the receiver exits with status 0", role="recv", spec="9",
      next="once its own FIN is ACKed and the incoming stream is complete, the receiver exits with status 0 (spec 9)",
      should="exited with status 0 within 5 s of its FIN being ACKed, with the stream on stdout")
def receiver_fin_exit(t):
    """The same start as 5.5.1. The suite ACKs the testee's FIN. Then the testee must exit with
    status 0 and its stdout must have the stream."""
    testee, peer = as_client(t)
    send_and_fin(peer)
    wait_own_fin(t, testee, peer)
    expect_exit(t, testee, peer)
    expect_output(t, testee, b"hello\n")


@case("5.5.3", "the receiver stays until its FIN is ACKed", role="recv", spec="9", next=WAIT_OWN_FIN,
      should="kept running for 1 s while its FIN was not ACKed")
def receiver_waits(t):
    """The suite ignores the testee's FIN for one second. During that time the testee must keep
    running."""
    testee, peer = as_client(t)
    peer.accept = lambda pkt: False
    send_and_fin(peer)
    peer.pump(1.0, lambda: not testee.alive())
    t.check(testee.alive(), f"the testee {testee.describe_exit()} although its FIN was never ACKed")


@case("5.5.4", "the receiver resends its FIN until it's ACKed", role="recv", spec="9", next=RESEND_OWN_FIN,
      should="sent its FIN at least twice during 1 s without an ACK, and exited with status 0 once it was ACKed")
def receiver_resends_fin(t):
    """The suite ignores the testee's FIN for one second. During that time the testee must send
    the FIN at least twice. Then the suite ACKs it, and the testee must exit with status 0."""
    testee, peer = as_client(t)
    peer.accept = lambda pkt: False
    send_and_fin(peer)
    peer.pump(1.0, lambda: not testee.alive())
    with next_step(WAIT_OWN_FIN, "kept running for 1 s while its FIN was not ACKed"):
        t.check(testee.alive(), f"the testee {testee.describe_exit()} although its FIN was never ACKed")
    fins = [pkt for pkt in peer.data if pkt.flags & FIN]
    t.check(len(fins) >= 2, f"the testee sent its FIN {len(fins)} time{'s' if len(fins) != 1 else ''} in 1 s "
            "without an ACK, expected at least 2")
    peer.accept = lambda pkt: True
    expect_exit(t, testee, peer)


@case("5.5.5", "a FIN that's repeated at the last moment still gets an ACK", role="recv", spec="9", next=LINGER,
      should="answered the suite's FIN, repeated 30 ms after its own FIN was ACKed, with an ACK that says cum=2")
def receiver_lingers(t):
    """Everything the suite sends takes 50 ms to arrive. The suite ACKs the testee's FIN and, 30 ms
    later, sends its own FIN once more, as if the testee's ACK for it had been lost. By the time
    that FIN arrives the testee has nothing left to wait for, but it has to linger for two round
    trips: an ACK with cum=2 must come back."""
    testee, peer = as_client(t)
    peer.delay = 0.05
    peer.on_kept = None
    send_and_fin(peer)
    wait_own_fin(t, testee, peer)
    peer.send_ack()
    peer.pump(0.03)
    start = len(peer.acks)
    peer.send_data(1, b"", FIN)
    peer.pump(0.3, lambda: len(peer.acks) > start)
    t.check(len(peer.acks) > start, "no ACK for a FIN that was repeated 30 ms after the testee's own FIN was ACKed")
    t.check(peer.acks[-1].cum == 2, f"the ACK for the repeated FIN has cum={peer.acks[-1].cum}, expected 2",
            "a repeated FIN is a duplicate: its ACK says the same cum as before, one past the FIN (spec 6.3, 9)")


# --- 5.6 sender: receiving while sending -------------------------------------

SENDER_ACKS = ("the sending side is a receiver too: a DATA packet from the peer gets an ACK, the same way the "
               "receiving program answers one, also while the sender waits for its own FIN to be ACKed (spec 6, 9)")


def hold_testee_fin(t, testee, peer):
    """Let the testee's stream through, but treat its FIN as lost until the case says otherwise."""
    peer.accept = lambda pkt: not pkt.flags & FIN
    peer.pump(0.05)


@case("5.6.1", "the sender ACKs a DATA packet from the other side", role="send", spec="6, 9", next=SENDER_ACKS,
      should="answered the suite's DATA packet (seq 0) with an ACK that says cum=1")
def sender_acks_data(t):
    """A connection carries a stream in each direction, and the sending program is a receiver
    too. While the testee is still waiting for its FIN to be ACKed, the suite sends it a DATA
    packet with seq 0. An ACK with cum=1 must come back."""
    testee, peer = as_server(t, SHORT)
    hold_testee_fin(t, testee, peer)
    deliver(peer, 0, b"going the other way\n")


@case("5.6.2", "the sender ACKs the other side's FIN and then exits", role="send", spec="9",
      next=("a FIN from the peer is a DATA packet like any other and gets an ACK; the sender exits with status 0 once "
            "its own FIN is ACKed (spec 9)"),
      should="ACKed the suite's FIN with cum=2, and exited with status 0 once its own FIN was ACKed")
def sender_receives(t):
    """As in 5.6.1, but after the DATA packet the suite also sends its FIN on seq 1. Both must be
    ACKed, with cum=2 at the end. Then the suite ACKs the testee's FIN and the testee must exit
    with status 0."""
    testee, peer = as_server(t, SHORT)
    hold_testee_fin(t, testee, peer)
    with next_step(SENDER_ACKS, "answered the suite's DATA packet (seq 0) with an ACK that says cum=1"):
        deliver(peer, 0, b"going the other way\n")
    peer.send_data(1, b"", FIN)
    peer.wait_ack("ACK with cum=2 for the FIN on seq=1", ACK_WAIT, lambda ack: ack.cum == 2)
    peer.accept = lambda pkt: True
    with next_step(should="sent its FIN again after the suite had treated it as lost, so that the suite could ACK it"):
        receive_stream(t, peer, SHORT, 5.0)
    expect_exit(t, testee, peer)


# --- 5.7 sender: ACKs that can't be right ------------------------------------

IGNORE_ACK_BEYOND = ("an ACK whose cum is past the next seq you would send acknowledges packets you never sent: "
                     "ignore the whole ACK, so the packet in flight is still resent (spec 5)")
IGNORE_TXN_BEYOND = ("an ACK whose txn isn't before the next txn you would use reports a transmission you never "
                     "made: ignore the whole ACK (spec 5)")
IGNORE_SHORT_ACK = ("an ACK whose body is shorter than 20 bytes, or shorter than 20 + nbits / 8 bytes, is ignored "
                    "as a whole; check the length before reading a field (spec 3.2)")
IGNORE_FOREIGN_ACK = "an ACK whose conn_id isn't the connection's is ignored, like any such packet (spec 2.1)"


def expect_ack_ignored(t, bogus, why):
    """Send a bogus ACK in reply to seq 0 and insist that seq 0 comes again."""
    testee, peer = as_server(t, SHORT)
    peer.on_kept = None
    with next_step("after the handshake, send the first DATA packet (spec 5)", "sent DATA seq 0 within 1 s"):
        peer.wait_data("DATA seq=0", 1.0, lambda pkt: pkt.seq == 0)
    for raw in bogus(peer):
        peer.endpoint.send(raw)
    with next_step(should=f"ignored {why} and sent DATA seq 0 again within 1.5 s"):
        start = len(peer.data)
        peer.pump(1.5, lambda: any(pkt.seq == 0 for pkt in peer.data[start:]) or not testee.alive())
        if testee.wait(0) == 0:
            raise Fail(f"the testee exited with status 0 after {why}: it took that ACK as covering its whole stream")
        t.check(testee.alive(), f"the testee {testee.describe_exit()} after {why}",
                "no datagram, whatever it contains, may make the program stop: one that can't be right is "
                "dropped (spec 2.1)")
        later = [pkt for pkt in peer.data[start:]]
        t.check(any(pkt.seq == 0 for pkt in later),
                f"no second copy of DATA seq=0 within 1500 ms after {why}"
                + (f"; the testee went on with seq={later[0].seq}, so it took that ACK as real" if later else ""))
    peer.on_kept = peer.send_ack
    peer.send_ack()
    with next_step("after the bogus ACK was ignored, a proper ACK covers the packet as usual (spec 5)",
                   "completed the stream after a proper ACK"):
        receive_stream(t, peer, SHORT, 5.0)
    expect_exit(t, testee, peer)


@case("5.7.1", "an ACK for packets that were never sent is ignored", role="send", spec="5", next=IGNORE_ACK_BEYOND,
      should="ignored an ACK with cum=500 and sent DATA seq 0 again within 1.5 s")
def ack_beyond(t):
    """The testee has sent two packets at most. The suite answers with an ACK that says cum=500.
    That can't be right, so the whole ACK must be ignored: seq 0 comes again, and after a proper
    ACK the stream completes and the testee exits with status 0."""
    expect_ack_ignored(t, lambda peer: [wire.ack(peer.conn_id, cum=500, limit=1524, txn=0)],
                       "an ACK with cum=500")


@case("5.7.2", "an ACK that reports a txn never used is ignored", role="send", spec="5", next=IGNORE_TXN_BEYOND,
      should="ignored an ACK with txn=9999 and sent DATA seq 0 again within 1.5 s")
def ack_txn_beyond(t):
    """The suite's ACK has a plausible cum=1 but reports txn=9999, a transmission the testee
    hasn't made. The ACK must be ignored as a whole, so seq 0 comes again."""
    expect_ack_ignored(t, lambda peer: [wire.ack(peer.conn_id, cum=1, limit=1025, txn=9999)],
                       "an ACK with txn=9999")


@case("5.7.3", "a malformed ACK is ignored", role="send", spec="3.2", next=IGNORE_SHORT_ACK,
      should="ignored two malformed ACKs and sent DATA seq 0 again within 1.5 s")
def ack_malformed(t):
    """Two ACKs that would acknowledge seq 0 if they were whole: one with its body cut to 19
    bytes, and one that claims a 64-bit bitmap but carries none. Both must be ignored."""
    def bogus(peer):
        good = wire.ack(peer.conn_id, cum=1, limit=1025, txn=0)
        claims_bitmap = good[:wire.HEADER_LEN] + struct.pack("!IIIIHH", 1, 1025, 0, 0, 64, 0)
        return [good[:-1], claims_bitmap]
    expect_ack_ignored(t, bogus, "two malformed ACKs")


@case("5.7.4", "an ACK with the wrong conn_id is ignored", role="send", spec="2.1", next=IGNORE_FOREIGN_ACK,
      should="ignored an ACK with a different conn_id and sent DATA seq 0 again within 1.5 s")
def ack_wrong_conn(t):
    """The suite's ACK would acknowledge seq 0, but it carries a different conn_id. Seq 0 must
    come again."""
    expect_ack_ignored(t, lambda peer: [wire.ack(peer.conn_id ^ 0x00010000, cum=1, limit=1025, txn=0)],
                       "an ACK with a different conn_id")


def garbage(conn_id, count, seed):
    """Datagrams an implementation must drop: too short, wrong version, wrong connection, unknown
    type, and ACKs that are cut off or acknowledge the impossible."""
    rng = random.Random(seed)
    made = []
    for _ in range(count):
        kind = rng.randrange(6)
        body = rng.randbytes(rng.randrange(0, 64))
        if kind == 0:
            made.append(rng.randbytes(rng.randrange(0, 16)))
        elif kind == 1:
            made.append(wire.header(rng.randrange(1, 7), conn_id, version=rng.choice([0, 2, 255])) + body)
        elif kind == 2:
            made.append(wire.header(rng.randrange(1, 7), conn_id ^ rng.randrange(1, 1 << 32),
                                    seq=rng.randrange(4), txn=rng.randrange(4)) + body)
        elif kind == 3:
            made.append(wire.header(rng.randrange(7, 256), conn_id, flags=rng.randrange(256),
                                    seq=rng.randrange(1 << 32), txn=rng.randrange(1 << 32)) + body)
        elif kind == 4:
            made.append(wire.header(wire.ACK, conn_id) + rng.randbytes(rng.randrange(0, 20)))
        else:
            made.append(wire.header(wire.ACK, conn_id) + struct.pack(
                "!IIIIHH", rng.randrange(1 << 20, 1 << 32), rng.randrange(1 << 32),
                rng.randrange(1 << 20, 1 << 32), rng.randrange(1 << 32), rng.randrange(0, 4096) & ~7, 0))
    return made


JUNK = ("drop every datagram that can't be right without a reply and without a change in state: shorter than 16 "
        "bytes, a version other than 1, a foreign conn_id, an unknown type, an ACK that is cut off or acknowledges "
        "what was never sent. None of them may make the program stop (spec 2.1, 3.2, 5)")


@case("5.7.5", "300 junk datagrams don't disturb a sender", role="send", spec="2.1", next=JUNK,
      should="sent the whole 100 KiB stream intact and exited with status 0, although 300 junk datagrams came along with the ACKs")
def junk_sender(t):
    """While the testee sends 100 KiB, the suite mixes junk in with its ACKs: datagrams that are
    too short, have the wrong version, a wrong conn_id, an unknown type, or are ACKs that are cut
    off or acknowledge data that was never sent. The junk is the same on every run. The stream
    must arrive intact and the testee must exit with status 0."""
    data = pattern(100 * 1024, seed=9)
    testee, peer = as_server(t, data)
    junk = garbage(peer.conn_id, 300, seed=6)

    def ack_with_junk():
        peer.send_ack()
        for _ in range(4):
            if junk:
                peer.endpoint.sock.sendto(junk.pop(), peer.endpoint.peer)

    peer.on_kept = ack_with_junk
    receive_stream(t, peer, data, 10.0)
    t.log(f"{300 - len(junk)} junk datagrams sent along with the ACKs")
    expect_exit(t, testee, peer)


# --- 5.8 receiver: stray and malformed packets -------------------------------

SYN_AGAIN = ("a server that gets its connection's SYN again, at any point, answers with another SYNACK and carries "
             "on: the client may have missed the first one (spec 4.3)")


@case("5.8.1", "a SYN in the middle of a connection gets a SYNACK and changes nothing", role="recv", spec="4.3",
      next=SYN_AGAIN,
      should="answered the repeated SYN with a SYNACK within 500 ms and then written the whole stream to stdout")
def syn_midstream(t):
    """After two DATA packets the suite sends its SYN again, as a client would if it had missed
    the SYNACK. The testee must answer with a SYNACK and carry on: the rest of the stream arrives
    and stdout has all of it."""
    testee, peer = as_client(t)
    deliver(peer, 0, b"one,")
    deliver(peer, 1, b"two,")
    peer.endpoint.send(wire.syn(peer.conn_id))
    if not peer.pump(0.5, lambda: any(pkt.type == wire.SYNACK for pkt in peer.others)):
        t.check_alive()
        raise Fail("no SYNACK within 500 ms for a SYN repeated in the middle of the connection")
    with next_step("a repeated SYN changes nothing about the stream: cum, the stored packets, and the output stay "
                   "as they were (spec 4.3)"):
        deliver(peer, 2, b"three\n")
        deliver(peer, 3, b"", FIN)
        expect_exit(t, testee, peer)
        expect_output(t, testee, b"one,two,three\n")


@case("5.8.2", "300 junk datagrams don't disturb a receiver", role="recv", spec="2.1", next=JUNK,
      should="survived 300 junk datagrams and written the stream, and nothing else, to stdout")
def junk_receiver(t):
    """In the middle of a stream the suite fires 300 datagrams that must all be dropped: too
    short, wrong version, wrong conn_id, unknown types, and ACKs that are cut off or acknowledge
    data that was never sent. The junk is the same on every run. The testee must survive, and
    stdout must have the stream and nothing else."""
    testee, peer = as_client(t)
    deliver(peer, 0, b"before,")
    for count, raw in enumerate(garbage(peer.conn_id, 300, seed=5)):
        peer.endpoint.sock.sendto(raw, peer.endpoint.peer)
        if count % 50 == 49:
            peer.pump(0.005)
    t.log("300 junk datagrams sent")
    peer.pump(0.1)
    t.check(testee.alive(), f"the testee {testee.describe_exit()} after 300 junk datagrams")
    deliver(peer, 1, b"after\n")
    deliver(peer, 2, b"", FIN)
    expect_exit(t, testee, peer)
    expect_output(t, testee, b"before,after\n")


# --- 5.9 receiver: keepalive and idle timeout --------------------------------

KEEPALIVE = ("a side that hasn't sent anything for 1 s sends an ACK, even with no data to acknowledge: before any "
             "DATA has arrived that ACK says cum 0, txn 0, and has no bitmap. Wait for packets with a timeout, so "
             "the program wakes up in time to send it (spec 10)")
IDLE_TIMEOUT = ("a side that hasn't received a valid packet of its connection for 15 s treats the connection as dead: "
                "it reports an error on stderr and exits with a nonzero status (spec 10)")
IDLE_RESET = ("every valid packet of the connection, an ACK included, restarts the idle timeout; only 15 s without "
              "any of them end the connection (spec 10)")


def idle_exit(t, testee, peer, should):
    """Stay silent for up to 19 s and insist that the testee gives up with a nonzero status, after
    12 s at the earliest."""
    started = time.monotonic()
    while testee.alive() and time.monotonic() - started < 19.0:
        peer.endpoint.packets(0.2)
    elapsed = time.monotonic() - started
    status = testee.wait(0)
    with next_step(IDLE_TIMEOUT, should):
        t.check(status is not None, "the testee is still running after 19 s of silence")
        t.check(status > 0, f"the testee {testee.describe_exit()} after {elapsed:.1f} s, expected a nonzero exit status",
                "a connection that died of the idle timeout is an error: exit with a nonzero status, not 0 "
                "(spec 10)")
        t.check(elapsed >= 12.0, f"the testee gave up after {elapsed:.1f} s, expected about 15 s",
                "the idle timeout is 15 s: count from the last valid packet received, and don't give up "
                "earlier (spec 10)")


@case("5.9.1", "a side with nothing to send still sends an ACK every second", role="recv", spec="10", next=KEEPALIVE,
      should="sent a packet at least every 1.6 s, including at least two ACKs with cum 0 and no bitmap, during 3.5 s without data")
def keepalive(t):
    """After the handshake the suite sends no data. It only answers path MTU probes, so the testee
    isn't kept busy probing. Over 3.5 s the testee must never go more than 1.6 s without sending
    a packet, and at least two of its packets must be ACKs with cum=0 and no bitmap."""
    _, peer = as_client(t)
    peer.answer_probes = True
    started = time.monotonic()
    peer.pump(3.5)
    t.check_alive()
    times = [started] + peer.arrivals + [time.monotonic()]
    longest = max(later - earlier for earlier, later in zip(times, times[1:]))
    t.check(longest <= 1.6, f"the testee was silent for {longest:.1f} s, a keepalive is due after 1 s")
    plain = [ack for ack in peer.acks if ack.cum == 0 and ack.nbits == 0]
    t.check(len(plain) >= 2, f"{len(plain)} keepalive ACK{'s' if len(plain) != 1 else ''} arrived in 3.5 s, expected at least 2")


@case("5.9.2", "a receiver that hears nothing gives up after 15 s", role="recv", spec="10", slow=True,
      next=IDLE_TIMEOUT, should="exited with a nonzero status between 12 and 19 s after the suite went silent")
def idle_timeout_receiver(t):
    """After the handshake the suite goes silent. The testee must treat the connection as dead
    once the idle timeout of 15 s has passed and exit with a nonzero status. Accepted: between 12
    and 19 s."""
    testee, peer = as_client(t)
    idle_exit(t, testee, peer, "exited with a nonzero status between 12 and 19 s after the suite went silent")


@case("5.9.3", "keepalives from the peer keep the connection open", role="recv", spec="10", slow=True,
      next=IDLE_RESET, should="kept running for 18 s while an ACK arrived every second, and then received a stream")
def kept_alive(t):
    """The suite sends nothing but an ACK every second, for 18 s. That's longer than the idle
    timeout, but the connection isn't idle. The testee must still be running at the end, and a
    stream sent then must arrive."""
    testee, peer = as_client(t)
    for _ in range(18):
        peer.send_ack()
        peer.pump(1.0)
        t.check(testee.alive(), f"the testee {testee.describe_exit()} although it got an ACK every second")
    with next_step("after a long quiet time the connection works as before (spec 10)"):
        send_and_fin(peer)
        expect_exit(t, testee, peer)
        expect_output(t, testee, b"hello\n")


# --- 5.10 sender: idle timeout -----------------------------------------------

@case("5.10.1", "a sender that hears nothing gives up after 15 s", role="send", spec="10", slow=True,
      next=IDLE_TIMEOUT,
      should="kept resending and then exited with a nonzero status between 12 and 19 s after the suite went silent")
def idle_timeout_sender(t):
    """After the handshake the suite goes silent and never ACKs anything. The testee keeps
    resending, but once 15 s have passed without a packet from the suite it must give up and exit
    with a nonzero status. Accepted: between 12 and 19 s."""
    testee, peer = as_server(t, SHORT)
    idle_exit(t, testee, peer,
              "kept resending and then exited with a nonzero status between 12 and 19 s after the suite went silent")
