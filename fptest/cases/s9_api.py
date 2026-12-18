"""Stage 9: the API. Small programs built on the library exercise what the earlier test programs
never needed: an echo that reads and writes on one connection at once, someone else's event loop
serving two connections, the statistics, and more than 1024 packets in flight.

The cases are small steps in order: each one adds one behaviour to what the cases before it
already need. Every group tests one program. A failure carries a "next:" hint that names the
smallest missing behaviour.
"""

import bisect
import os
import re
import socket
import time

from .. import wire
from ..harness import HOST, Fail, free_port, next_step, same_bytes
from ..peer import Peer
from ..registry import case, group
from .s0_refresher import pattern
from .s2_stop_and_wait import FIN, as_client, as_server, expect_exit, receive_stream
from .s8_pmtu import probe

GUIDE = "guide/9-api"
BEEJ = "https://beej.us/guide/bgnet/html/"
BLOCKING = ("Beej's Guide 7.1: Blocking", BEEJ + "#blocking")
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
POLL_MAN = ("Beej's Guide 9.17: poll()", BEEJ + "#pollman")
FCNTL = ("Beej's Guide 9.11: fcntl()", BEEJ + "#fcntlman")
RFC6298 = ("RFC 6298, section 2: The Basic Algorithm", "https://www.rfc-editor.org/rfc/rfc6298.html#section-2")
RFC7323 = ("RFC 7323, section 1.1: TCP Performance (long, fat networks)",
           "https://www.rfc-editor.org/rfc/rfc7323.html#section-1.1")

group("9", "API")
group("9.1", "Echo program: echoing a stream", chapter=f"{GUIDE}/9.1-echo-program.org",
      spec="6.1, 9", reading=[BLOCKING, FCNTL])
group("9.2", "Echo program: when the echo can't go out", chapter=f"{GUIDE}/9.2-echo-backpressure.org",
      spec="8, 11", reading=[BLOCKING, POLL])
group("9.3", "Two-port echo program: one loop for two connections", chapter=f"{GUIDE}/9.3-two-connections.org",
      spec="9, 10", reading=[POLL, POLL_MAN])
group("9.4", "Sender with statistics: counting and timing", chapter=f"{GUIDE}/9.4-statistics.org",
      spec="7.1, 7.2, 12", reading=[RFC6298])
group("9.5", "Fixed-rate sender: a long fat path", chapter=f"{GUIDE}/9.5-long-fat-path.org",
      spec="8", reading=[RFC7323])

MBIT = 1_000_000


def line(seq):
    """The payload of the suite's packet `seq` in the echo cases: four digits and a newline."""
    return b"%04d\n" % seq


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
            raise Fail(f"after {timeout:.0f} s the testee has ACKed {peer.acked} of {count} packets "
                       f"and its limit is {peer.their_limit}",
                       "the echo program receives like the receiver of the earlier stages: it ACKs what arrives "
                       "and moves its limit as it reads (spec 6, 8)",
                       f"ACKed all {count} packets of the suite's stream within {timeout:.0f} s")
    return next_seq


# --- 9.1 echo program: echoing a stream --------------------------------------

ECHO_BACK = ("send back what arrives: every byte read from the connection goes out again on the same connection, "
             "as the program's own stream starting at seq 0, without waiting for the end of the suite's stream "
             "(spec 5, 6.1)")
ACK_INPUT = ("the echo program receives like the receiver of the earlier stages: answer each DATA packet with an "
             "ACK (spec 6.2)")
ECHO_FIN = ("once the suite's stream has ended and everything has been sent back, end the echo with a FIN of its "
            "own (spec 9)")
ECHO_EXIT = ("once both streams are over, the suite's FIN received and the echo's FIN ACKed, close the connection "
             "and exit with status 0 (spec 9)")


def finish_input(t, peer, fin_seq):
    """Send the suite's FIN on `fin_seq` until the testee has ACKed it."""
    deadline = time.monotonic() + 5.0
    while peer.acked <= fin_seq:
        peer.send_data(fin_seq, b"", FIN)
        peer.pump(0.1, lambda: peer.acked > fin_seq)
        if time.monotonic() > deadline:
            t.check_alive()
            raise Fail(f"the FIN on seq={fin_seq} was sent repeatedly for 5 s and never ACKed",
                       "the suite's FIN is a DATA packet like the others: ACK it (spec 9)",
                       f"ACKed the suite's FIN on seq={fin_seq}")


def collect_echo(t, peer, expected):
    """Wait for the testee's whole stream, FIN included, and compare it with `expected`."""
    if not peer.pump(5.0, peer.stream_done):
        t.check_alive()
        got = peer.stream()
        hint = ECHO_FIN if got == expected else ECHO_BACK
        raise Fail(f"the echo isn't complete 5 s after the suite's stream ended: {peer.progress()}, "
                   f"{len(got)} of {len(expected)} bytes", hint,
                   "sent back every byte and then a FIN, within 5 s of the end of the suite's stream")
    peer.check_problems()
    same_bytes(t, peer.stream(), expected, what="the echo")


def end_and_compare(t, testee, peer, fin_seq, expected):
    """Send our FIN, collect the rest of the echo, compare it with what we sent, and insist on exit
    status 0."""
    finish_input(t, peer, fin_seq)
    collect_echo(t, peer, expected)
    expect_exit(t, testee, peer, running=ECHO_EXIT)


@case("9.1.1", "one line comes back", role="echo", spec="5, 6.1", next=ECHO_BACK,
      should="sent the 5 bytes of the suite's first DATA packet back as its own DATA within 1 s")
def echo_one_line(t):
    """The echo program accepts a connection and sends back every byte it receives. The suite
    sends one DATA packet with 5 bytes and nothing else, no FIN. Within 1 s the same 5 bytes must
    come back as the start of the testee's own stream."""
    _, peer = as_client(t, "echo")
    expected = line(0)
    peer.send_data(0, expected)
    if not peer.pump(1.0, lambda: len(peer.stream()) >= len(expected)):
        t.check_alive()
        if peer.acked == 0:
            raise Fail("the echo program didn't ACK the suite's DATA packet within 1 s", ACK_INPUT,
                       "ACKed the suite's DATA packet")
        raise Fail(f"the suite's DATA packet was ACKed, but within 1 s only {len(peer.stream())} of its "
                   f"{len(expected)} bytes came back")
    peer.check_problems()
    same_bytes(t, peer.stream()[:len(expected)], expected, what="the echo")


@case("9.1.2", "after the suite's FIN, the echo ends with a FIN", role="echo", spec="9", next=ECHO_FIN,
      should="ended its echo with a FIN of its own once the suite's stream had ended")
def echo_fin(t):
    """The suite sends one line and then its FIN. The line must come back, followed by a FIN on
    the testee's own stream."""
    _, peer = as_client(t, "echo")
    peer.send_data(0, line(0))
    finish_input(t, peer, 1)
    collect_echo(t, peer, line(0))


@case("9.1.3", "what goes in comes back, and the program exits", role="echo", spec="9", next=ECHO_EXIT,
      should="sent back all 20 lines in order, ended with a FIN, and exited with status 0")
def echo_basic(t):
    """The suite sends 20 short packets and then its FIN. The same bytes must come back as a
    stream of their own, ending in a FIN, and the testee must exit with status 0."""
    testee, peer = as_client(t, "echo")
    with next_step(ECHO_BACK, "ACKed and sent back all 20 lines"):
        pour(t, peer, 20)
    end_and_compare(t, testee, peer, 20, b"".join(line(seq) for seq in range(20)))


@case("9.1.4", "the echo starts while the input is still arriving", role="echo", spec="6.1",
      next="read and write in turns: send back what has arrived so far before reading on, instead of reading "
           "until the end of the stream first (spec 6.1)",
      should="sent back the first part of a 1.2 MB stream while the rest was still arriving")
def echo_concurrent(t):
    """The suite sends 1.2 MB in ten parts with 40 ms between them. A program that reads until end
    of stream before it writes anything shows no echo until the end. Here the echo of the first
    part must have arrived before the suite sends the sixth."""
    testee, peer = as_client(t, "echo")
    data = pattern(1000 * 1200)

    def payload(seq):
        return data[seq * 1200:(seq + 1) * 1200]

    next_seq = 0
    for part in range(10):
        if part == 5:
            t.check(peer.cum >= 100, f"half of the input is sent and only {peer.cum} packets of echo have arrived")
        next_seq = pour(t, peer, (part + 1) * 100, payload, first=next_seq)
        peer.pump(0.04)
    end_and_compare(t, testee, peer, 1000, data)


# --- 9.2 echo program: when the echo can't go out ------------------------------

STOP_READING = ("when what you read can't be sent on, stop reading from the connection: then the limit you "
                "announce stops moving, and the peer has to wait instead of filling your memory (spec 8)")
SERVE_WHILE_STUCK = ("while the echo can't go out, the connection still has to be served: received packets are "
                     "processed, PROBEs answered, and timers kept, even though nothing new is read or written "
                     "(spec 11)")


def stuck_echo(t):
    """Hold the suite's limit at 1024 and send full packets for 1.5 s, up to 8000 of them.
    Returns (testee, peer, data, payload, next_seq)."""
    testee, peer = as_client(t, "echo")
    data = pattern(8000 * 1200, seed=1)

    def payload(seq):
        return data[seq * 1200:(seq + 1) * 1200]

    peer.limit = 1024
    next_seq = pour(t, peer, 8000, payload, timeout=1.5, partial=True)
    t.check_alive()
    t.log(f"with the echo blocked, the testee took {peer.acked} packets and announced limit={peer.their_limit}")
    return testee, peer, data, payload, next_seq


def check_stuck(t, peer):
    t.check(peer.their_limit < 6000,
            f"the testee's limit went up to {peer.their_limit} although it can't send the echo on", STOP_READING)
    t.check(len(peer.stream()) <= 1024 * 1456,
            f"{len(peer.stream())} bytes of echo arrived while the suite's limit was 1024 packets",
            "never send a packet whose seq isn't below the limit the peer announced (spec 8)")


@case("9.2.1", "while the echo can't go out, the program stops taking more", role="echo", spec="8",
      next=STOP_READING,
      should="stopped reading once its echo was held up, so its limit stopped well below 6000")
def echo_stops_reading(t):
    """The suite holds its own limit at 1024, so the testee can send back the first 1024 packets
    and then has to stop. The suite keeps sending full packets for 1.5 s, up to 8000 of them. The
    testee can't get rid of what it reads, so it has to stop reading, and its limit has to stop
    moving well before 6000: a program that buffers without bound fails here."""
    _, peer, _, _, _ = stuck_echo(t)
    check_stuck(t, peer)


@case("9.2.2", "while it's stuck, it still answers a PROBE", role="echo", spec="11", next=SERVE_WHILE_STUCK,
      should="answered a PROBE while its echo was held up")
def echo_stuck_probe(t):
    """The same situation as in 9.2.1. While the testee is stuck, the suite sends it a PROBE with
    1300 bytes, and a PROBE_ACK must come back within 200 ms."""
    _, peer, _, _, _ = stuck_echo(t)
    probe(peer, 1300, hint=SERVE_WHILE_STUCK)


@case("9.2.3", "once the echo can go out again, everything comes through", role="echo", spec="8",
      next="once the peer's limit moves on, the held-up echo goes out, reading resumes, and the limit you announce "
           "moves again (spec 8)",
      should="sent back all 9.6 MB once the suite raised its limit, and exited with status 0")
def echo_backpressure(t):
    """The situation of 9.2.1 and 9.2.2 again, with all their checks. Then the suite raises its
    limit, and everything must come through: all 9.6 MB echoed, and exit status 0."""
    testee, peer, data, payload, next_seq = stuck_echo(t)
    check_stuck(t, peer)
    probe(peer, 1300, hint=SERVE_WHILE_STUCK)
    peer.limit = None
    peer.send_ack()
    pour(t, peer, 8000, payload, first=next_seq, timeout=15.0)
    end_and_compare(t, testee, peer, 8000, data)


# --- 9.3 two-port echo program: one loop for two connections --------------------

BOTH_PORTS = ("the program listens on both ports and answers a SYN on each one with a SYNACK; the suite opens the "
              "first connection before the second (spec 4.1)")
NO_BLOCKING = ("serve both connections from one loop that waits on both sockets at once and never blocks on one of "
               "them: whatever arrives on either connection is echoed right away (spec 6.2)")


def two_connections(t):
    """Start the two-connection echo and open both, one after the other."""
    ports = [free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_DGRAM)]
    testee = t.start_testee("echo2", port=ports[0], port2=ports[1])
    peers = []
    with next_step(BOTH_PORTS, "listened on both ports and answered a SYN on each with a SYNACK within 500 ms"):
        for index, port in enumerate(ports):
            t.wait_bound(testee, port, socket.SOCK_DGRAM)
            client = t.endpoint(peer=(HOST, port))
            conn_id = 0xA0000000 + index
            client.send(wire.syn(conn_id))
            client.expect(wire.SYNACK, 0.5, f"SYNACK on connection {index + 1}")
            peers.append(Peer(t, client, conn_id))
    return testee, peers


def pump_both(peers, duration, until=None):
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        for peer in peers:
            peer.pump(0.01)
        if until and until():
            return True
    return False


@case("9.3.1", "both ports accept a connection", role="echo2", spec="4.1", next=BOTH_PORTS,
      should="answered a SYN on the first port and then a SYN on the second port, each with a SYNACK")
def two_accepted(t):
    """The second echo program listens on two ports. The suite opens a connection to the first and
    then one to the second; each SYN must be answered with a SYNACK within 500 ms."""
    two_connections(t)


@case("9.3.2", "a line on the first connection comes back", role="echo2", spec="6.1", next=ECHO_BACK,
      should="sent back a line on the first connection within 300 ms")
def first_connection_echoes(t):
    """With both connections open, the suite sends one line on the first one. The echo must come
    back on that connection within 300 ms."""
    _, peers = two_connections(t)
    text = b"connection 1 round 0\n"
    peers[0].send_data(0, text)
    if not pump_both(peers, 0.3, lambda: peers[0].cum > 0):
        t.check_alive()
        raise Fail("no echo on connection 1 within 300 ms")
    t.check(peers[0].held[0] == text, "connection 1 echoed something else")


@case("9.3.3", "both connections echo, turn by turn", role="echo2", spec="6.1", next=NO_BLOCKING,
      should="sent back each line on its own connection within 300 ms, for ten rounds on both connections")
def two_at_once(t):
    """The suite sends a line on one connection, a line on the other, ten times over. Every echo
    must arrive within 300 ms. A program that blocks on one connection leaves the other one
    waiting."""
    _, peers = two_connections(t)
    for round_number in range(10):
        for index, peer in enumerate(peers):
            text = b"connection %d round %d\n" % (index + 1, round_number)
            peer.send_data(round_number, text)
            if not pump_both(peers, 0.3, lambda: peer.cum > round_number):
                t.check_alive()
                raise Fail(f"no echo on connection {index + 1} within 300 ms in round {round_number + 1}")
            t.check(peer.held[round_number] == text, f"connection {index + 1} echoed something else in round {round_number + 1}",
                    "each connection echoes its own stream: what arrives on one goes back on the same one (spec 6.1)")


@case("9.3.4", "both connections keep their timers", role="echo2", spec="10",
      next="when it waits, the loop wakes up in time for the earliest timer of either connection, so each one "
           "sends its keepalive after 1 s without sending (spec 10)",
      should="sent a packet on each idle connection at least every 1.6 s")
def two_keepalive(t):
    """With both connections open and nothing to do, the loop still has to wake up for each one's
    timers. Over 3.5 s neither connection may go more than 1.6 s without sending a packet. The
    suite answers path MTU probes so the testee isn't kept busy with those."""
    _, peers = two_connections(t)
    for peer in peers:
        peer.answer_probes = True
    started = time.monotonic()
    pump_both(peers, 3.5)
    t.check_alive()
    for index, peer in enumerate(peers):
        times = [started] + peer.arrivals + [time.monotonic()]
        longest = max(later - earlier for earlier, later in zip(times, times[1:]))
        t.check(longest <= 1.6, f"connection {index + 1} was silent for {longest:.1f} s, a keepalive is due after 1 s")


def cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as stat:
        fields = stat.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


@case("9.3.5", "the loop sleeps when there's nothing to do", role="echo2", spec="10",
      next="wait with a timeout that ends when the next timer of either connection is due, not with a timeout of "
           "zero: the library has to be able to say when that is (spec 10)",
      should="used at most 0.2 s of CPU time in 2 s while both connections were idle")
def loop_sleeps(t):
    """An event loop that polls with a timeout of zero works, and burns a whole CPU doing it. With
    both connections open and idle, the suite measures the testee's CPU time over 2 s. It may use
    at most 0.2 s. The library has to say when its next timer is due, and the loop has to sleep
    until then."""
    testee, peers = two_connections(t)
    for peer in peers:
        peer.answer_probes = True
    pump_both(peers, 0.5)
    try:
        before = cpu_seconds(testee.proc.pid)
    except OSError:
        t.log("no /proc on this system, CPU time can't be measured")
        return
    pump_both(peers, 2.0)
    used = cpu_seconds(testee.proc.pid) - before
    t.log(f"the testee used {used:.2f} s of CPU time in 2 s")
    t.check(used <= 0.2, f"the idle testee used {used:.2f} s of CPU time in 2 s, expected 0.2 s at most")


# --- 9.4 sender with statistics: counting and timing ---------------------------

STATS = re.compile(rb"^stats (.*)$", re.MULTILINE)
FIELDS = ("bytes_sent", "bytes_acked", "packets_sent", "packets_lost", "packets_retransmitted", "srtt_us", "min_rtt_us")
STATS_LINE = ("once everything is ACKed, print one line to stderr: the word stats, then " +
              ", ".join(f"{field}=N" for field in FIELDS) +
              ", separated by spaces; at this step the numbers may still be 0 (spec 12)")


def transfer_with_stats(t, seed):
    """200 kB over a 40 ms path that loses one transmission in nine. Returns what the testee
    reported and what the suite saw."""
    data = pattern(200_000, seed=seed)
    testee, peer = as_server(t, data, delay=0.04, role="send_stats")
    dropped = []

    def accept(pkt):
        if pkt.txn % 9 == 4:
            dropped.append(pkt)
            return False
        return True

    peer.accept = accept
    with next_step(should="sent the whole 200 kB stream within 15 s over a 40 ms path that loses one transmission "
                          "in nine"):
        receive_stream(t, peer, data, 15.0)
    expect_exit(t, testee, peer)
    with next_step(STATS_LINE, "printed a line to stderr that starts with \"stats \" and gives a number for each of "
                               "the seven fields"):
        lines = STATS.findall(testee.stderr())
        t.check(lines, 'the testee printed no line starting with "stats " to stderr')
        stats = dict(part.split("=", 1) for part in lines[-1].decode().split() if "=" in part)
        for field in FIELDS:
            t.check(field in stats and stats[field].isdigit(),
                    f"the stats line has no number for {field}: {lines[-1].decode()}")
    t.log(f"the testee reports: {lines[-1].decode()}")
    return {field: int(stats[field]) for field in FIELDS}, data, peer, dropped


@case("9.4.1", "at the end, a stats line goes to stderr", role="send_stats", spec="12", next=STATS_LINE,
      should="printed a line to stderr that starts with \"stats \" and gives a number for each of the seven fields")
def stats_line(t):
    """The third program sends like the sender of the earlier stages and, once everything is
    ACKed, prints one line to stderr: "stats" followed by name=value pairs for bytes_sent,
    bytes_acked, packets_sent, packets_lost, packets_retransmitted, srtt_us, and min_rtt_us. Here
    only the line's form is checked: every field present, every value a number. The values are
    checked in the next cases."""
    transfer_with_stats(t, seed=1)


@case("9.4.2", "bytes_acked is the length of the stream", role="send_stats", spec="12",
      next="bytes_acked counts the payload bytes that ACKs have covered, each byte once, however often it was "
           "sent: after a complete transfer it is the length of the stream (spec 12)",
      should="reported bytes_acked=200000 for a 200 kB stream")
def stats_bytes_acked(t):
    """The suite sends a 200 kB stream through a path that loses one transmission in nine.
    bytes_acked must be 200,000."""
    stats, data, _, _ = transfer_with_stats(t, seed=1)
    t.check(stats["bytes_acked"] == len(data), f"bytes_acked is {stats['bytes_acked']}, the suite counted {len(data)}")


@case("9.4.3", "packets_sent and bytes_sent count every DATA packet, resends included", role="send_stats",
      spec="12",
      next="packets_sent counts every DATA packet that went out, first copies and resends alike, the FIN too; "
           "bytes_sent adds up their payloads (spec 12)",
      should="reported in packets_sent and bytes_sent exactly the DATA packets and payload bytes the suite saw")
def stats_sent(t):
    """packets_sent must equal the number of DATA packets the suite saw, retransmissions included,
    and bytes_sent the sum of their payloads."""
    stats, _, peer, _ = transfer_with_stats(t, seed=1)
    wanted = {
        "packets_sent": len(peer.data),
        "bytes_sent": sum(len(pkt.payload) for pkt in peer.data),
    }
    for field, value in wanted.items():
        t.check(stats[field] == value, f"{field} is {stats[field]}, the suite counted {value}")


@case("9.4.4", "packets_retransmitted and packets_lost count the resends and the losses", role="send_stats",
      spec="7.2, 7.3, 12",
      next="packets_retransmitted counts the DATA packets sent again, one for each resend; packets_lost counts the "
           "packets declared lost, by ACKs or by timeout (spec 7.2, 7.3, 12)",
      should="reported as many retransmissions as the suite saw repeated packets, and at least as many losses as "
             "the suite caused")
def stats_counters(t):
    """packets_retransmitted must equal the number of repeated DATA packets the suite saw, and
    packets_lost must be at least the number of packets the suite dropped."""
    stats, _, peer, dropped = transfer_with_stats(t, seed=1)
    repeats = len(peer.data) - len({pkt.seq for pkt in peer.data})
    t.check(stats["packets_retransmitted"] == repeats,
            f"packets_retransmitted is {stats['packets_retransmitted']}, the suite counted {repeats}")
    t.check(stats["packets_lost"] >= len(dropped),
            f"packets_lost is {stats['packets_lost']}, but the suite dropped {len(dropped)} packets")


@case("9.4.5", "min_rtt_us matches the path", role="send_stats", spec="7.1",
      next="min_rtt_us is the smallest round-trip sample, in microseconds: the time from sending a transmission to "
           "the ACK that reports its txn (spec 7.1)",
      should="reported a min_rtt_us between 40,000 and 50,000 on a path with a 40 ms round trip")
def stats_min_rtt(t):
    """On the 40 ms path, min_rtt_us must be between 40,000 and 50,000."""
    stats, _, _, _ = transfer_with_stats(t, seed=2)
    t.check(40_000 <= stats["min_rtt_us"] <= 50_000, f"min_rtt_us is {stats['min_rtt_us']} on a path with a 40 ms round trip")


@case("9.4.6", "srtt_us matches the path", role="send_stats", spec="7.1",
      next="srtt_us is the smoothed round-trip time in microseconds, computed from the samples as spec 7.1 "
           "describes (spec 7.1)",
      should="reported an srtt_us between 40,000 and 60,000 on a path with a 40 ms round trip")
def stats_rtt(t):
    """On the same 40 ms path, srtt_us must be between 40,000 and 60,000."""
    stats, _, _, _ = transfer_with_stats(t, seed=2)
    t.check(40_000 <= stats["srtt_us"] <= 60_000, f"srtt_us is {stats['srtt_us']} on a path with a 40 ms round trip")


# --- 9.5 fixed-rate sender: a long fat path ------------------------------------

LONG_DELAY = 1.5   # seconds the suite's ACKs take to reach the testee
RATE = 10 * MBIT
MORE_IN_FLIGHT = ("on a path whose round trip holds more than 1024 packets, more than 1024 packets have to be in "
                  "flight: mark the last packet the limit allows as LIMITED so the receiver doubles its window, and "
                  "keep room for more than 1024 packets that aren't ACKed yet (spec 8)")


def long_fat_sender(t, seed):
    """Start the fixed-rate sender on a 1.5 s path. Returns (peer, started, ahead), where ahead[0]
    keeps the largest number of packets the testee has sent beyond the cum it knew about."""
    data = pattern(16_000_000, seed=seed)
    _, peer = as_server(t, data, delay=LONG_DELAY, role="send_fixed", rate=RATE)
    started = time.monotonic()
    times, cums, ahead = [], [], [0]

    def accept(pkt):
        # The testee learns the suite's cum one path delay after the suite had it. Allow 50 ms on top.
        index = bisect.bisect_right(times, pkt.at - LONG_DELAY + 0.05)
        known = cums[index - 1] if index else 0
        ahead[0] = max(ahead[0], pkt.seq - known)
        times.append(pkt.at)
        cums.append(peer.cum)
        return True

    peer.accept = accept
    return peer, started, ahead


@case("9.5.1", "more than 1024 packets get into flight", role="send_fixed", spec="8", slow=True,
      next=MORE_IN_FLIGHT,
      should="sent more than 1024 packets past the last cum it had heard of, on a path with a 1.5 s round trip")
def many_in_flight(t):
    """The testee sends at a fixed 10 Mbit/s over a path with a round trip of 1.5 s. At that rate
    about 1500 packets are on their way at any moment, more than the window of 1024 both sides
    start with. The suite's receiver doubles its window when it sees the LIMITED flag, as the spec
    says. Within 8 s the testee must send a packet more than 1024 seqs beyond the cum it had
    heard of when it sent it."""
    peer, _, ahead = long_fat_sender(t, seed=3)
    peer.pump(8.0, lambda: ahead[0] > 1024 or peer.stream_done())
    t.check_alive()
    peer.check_problems()
    t.log(f"at most {ahead[0]} packets were sent beyond the cum the testee knew, the suite's window is {peer.window} packets")
    t.check(ahead[0] > 1024, f"in 8 s the testee never had more than {ahead[0]} packets in flight on a path with a "
            "1.5 s round trip")


@case("9.5.2", "a long fat path is filled at 9 Mbit/s or more", role="send_fixed", spec="8", slow=True,
      next=MORE_IN_FLIGHT,
      should="delivered new data at 9 Mbit/s or more between second 6 and second 12, on a path with a 1.5 s round trip")
def long_fat_path(t):
    """The same 10 Mbit/s over a 1.5 s round trip. Between second 6 and second 12, new data must
    arrive at 9 Mbit/s or more. A sender that's stuck at 1024 packets per round trip gets to
    6.5 Mbit/s."""
    peer, started, _ = long_fat_sender(t, seed=3)
    peer.pump(12.0, lambda: peer.stream_done())
    t.check_alive()
    peer.check_problems()
    seen, fresh = set(), 0
    for pkt in peer.data:
        if pkt.seq not in seen and 6.0 <= pkt.at - started < 12.0:
            fresh += len(pkt.payload)
        seen.add(pkt.seq)
    got = fresh * 8 / 6.0
    t.log(f"new data arrived at {got / MBIT:.2f} Mbit/s between second 6 and second 12, the suite's window is {peer.window} packets")
    t.check(got >= 0.9 * RATE, f"new data arrived at {got / MBIT:.2f} Mbit/s on a path with a 1.5 s round trip, expected at least 9 of the 10 Mbit/s")
