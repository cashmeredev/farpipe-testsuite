"""Stage 6: fixed-rate pacing. SPEC.org section 12.

The testee is the sender, started with a fixed rate (role send_fixed). The suite receives and
measures: every byte of every DATA packet, header included, against the time it took.

The cases are small steps in order. First the program has to accept the rate and still work,
then it must not be faster than the rate, not even for a moment, then not slower, and then the
rate has to hold through losses and pauses.
"""

import time

from ..harness import Fail, next_step
from ..registry import case, group
from .s0_refresher import pattern
from .s2_stop_and_wait import SENDER_EXIT, as_server, expect_exit, get_stream

GUIDE = "guide/6-fixed-rate-pacing"
BEEJ = "https://beej.us/guide/bgnet/html/"
BLOCKING = ("Beej's Guide 7.1: Blocking", BEEJ + "#blocking")
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
POLL_MAN = ("Beej's Guide 9.17: poll()", BEEJ + "#pollman")
CLOCK = ("clock_gettime(2), Linux manual page", "https://man7.org/linux/man-pages/man2/clock_gettime.2.html")
TOKEN_BUCKET = ("Token bucket (Wikipedia)", "https://en.wikipedia.org/wiki/Token_bucket")

group("6", "Fixed-rate pacing")
group("6.1", "Sender: holding a fixed rate", chapter=f"{GUIDE}/6.1-sender-fixed-rate.org",
      spec="12", reading=[CLOCK, BLOCKING, POLL, POLL_MAN])
group("6.2", "Sender: the rate through losses and pauses", chapter=f"{GUIDE}/6.2-sender-losses-and-pauses.org",
      spec="7, 8, 12", reading=[TOKEN_BUCKET, POLL])

MBIT = 1_000_000
IDLE = 5.0  # seconds of silence after which a case stops waiting for the stream

RATE_ARG = ("the program is started with a rate in bits per second, as the send_fixed line of your config "
            "says; it reads the rate, then connects and sends exactly as before (spec 12)")
PACE = ("space the DATA packets out: at a rate of R bits per second, a packet of n bytes, header included, "
        "takes n * 8 / R seconds, and the next packet goes out only once that time has passed (spec 12)")
PACE_PRECISELY = ("the wait between packets is a little too short: compute it from the full packet size, the "
                  "16-byte header included, and measure time with a clock that has microsecond resolution; "
                  "a wait rounded down to whole milliseconds adds up (spec 12)")
NO_BURSTS = ("send each packet on its own once its time has come, instead of several at once followed by a "
             "long wait; a burst of what the rate allows in 1 ms, at least two packets, is fine (spec 12)")
NOT_SLOWER = ("the sender is slower than the rate: compute when the next packet is due from when the previous "
              "one was due, not from when the program got round to sending it, so small delays don't add up, "
              "and send the packet as soon as it is due (spec 12)")
RATE_FROM_ARG = ("the rate is whatever the program was started with: take it from the command line, don't "
                 "build one in (spec 12)")
LOSS_NO_SLOWDOWN = ("a loss means \"send this packet again\" and nothing more: the rate stays where it is "
                    "(spec 12)")
RETRANSMIT_COUNTS = ("a retransmission costs the same as any other packet: it waits for its turn at the rate "
                     "like new data does (spec 12)")
NO_SAVING = ("while the sender waits for the limit, it doesn't save up sending time: after a pause it may send "
             "at most what the rate allows in 1 ms, at least two packets, at once, and then paces as before "
             "(spec 12)")


def fixed(t, data, rate):
    """Start the sender with a fixed rate and accept its connection."""
    try:
        testee, peer = as_server(t, data, role="send_fixed", rate=rate)
    except Fail:
        if t.testees and not t.testees[-1].alive():
            raise Fail(f"the sender {t.testees[-1].describe_exit()} before it sent a SYN, started as: "
                       f"{' '.join(t.testees[-1].argv)}", RATE_ARG,
                       "accepted the rate on its command line and sent a SYN within 1 s") from None
        raise
    peer.started = time.monotonic()
    return testee, peer


def transfer(t, data, rate, timeout=10.0):
    """Start the sender, receive its whole stream, and return the testee and the peer."""
    testee, peer = fixed(t, data, rate)
    get_stream(t, testee, peer, data, timeout, idle=IDLE)
    return testee, peer


def wire_rate(peer):
    """Bits per second on the wire, measured across all DATA packets from first to last."""
    packets = peer.data
    span = packets[-1].at - packets[0].at
    sent = sum(len(pkt.raw) for pkt in packets[1:])
    return sent * 8 / span if span > 0 else float("inf")


def measure(t, peer):
    measured = wire_rate(peer)
    t.log(f"measured {measured / MBIT:.2f} Mbit/s over {len(peer.data)} DATA packets")
    return measured


def accepted(rate, tolerance):
    return f"accepted: {rate * (1 - tolerance) / MBIT:.1f} to {rate * (1 + tolerance) / MBIT:.1f}"


def check_not_faster(t, measured, rate, tolerance=0.10, too_fast=None):
    high = rate * (1 + tolerance)
    if measured <= high:
        return
    hint = too_fast or (PACE if measured > 1.5 * rate else PACE_PRECISELY)
    t.check(False, f"the testee sent at {measured / MBIT:.2f} Mbit/s, expected {rate / MBIT:.0f} Mbit/s "
                   f"({accepted(rate, tolerance)})", hint)


def check_not_slower(t, measured, rate, tolerance=0.10, too_slow=None):
    low = rate * (1 - tolerance)
    if measured >= low:
        return
    t.check(False, f"the testee sent at {measured / MBIT:.2f} Mbit/s, expected {rate / MBIT:.0f} Mbit/s "
                   f"({accepted(rate, tolerance)})", too_slow or NOT_SLOWER)


def expect_rate(t, peer, rate, tolerance=0.10, too_fast=None, too_slow=None):
    measured = measure(t, peer)
    check_not_faster(t, measured, rate, tolerance, too_fast)
    check_not_slower(t, measured, rate, tolerance, too_slow)


def busiest_window(packets, width):
    """The most bytes that arrived within any stretch of `width` seconds."""
    most, total, start = 0, 0, 0
    for pkt in packets:
        total += len(pkt.raw)
        while pkt.at - packets[start].at > width:
            total -= len(packets[start].raw)
            start += 1
        most = max(most, total)
    return most


# --- 6.1 sender: holding a fixed rate ----------------------------------------

@case("6.1.1", "with a rate given, the stream still arrives", role="send_fixed", spec="12", next=RATE_ARG,
      should="accepted a rate of 2 Mbit/s on its command line, sent the 50 kB stream intact, and exited with status 0")
def rate_accepted(t):
    """The testee is started the way the send_fixed line of the config says, with a rate of
    2 Mbit/s, and gets 50 kB to send. How fast it sends doesn't matter yet: the stream must
    arrive intact and the testee must exit with status 0, as in the stages before."""
    data = pattern(50_000, seed=10)
    testee, peer = transfer(t, data, 2 * MBIT)
    expect_exit(t, testee, peer, running=SENDER_EXIT)


@case("6.1.2", "at 2 Mbit/s, it isn't faster than 2 Mbit/s", role="send_fixed", spec="12", next=PACE,
      should="sent the 500 kB at no more than 2.2 Mbit/s, counting every byte of every DATA packet")
def not_faster(t):
    """The testee is started with a rate of 2 Mbit/s and gets 500 kB to send, which takes about
    two seconds at that rate. The suite adds up every byte of every DATA packet, header included,
    and divides by the time between the first and the last. The result may be at most 10% above
    the rate. Being slower doesn't matter yet."""
    data = pattern(500_000)
    _, peer = transfer(t, data, 2 * MBIT)
    check_not_faster(t, measure(t, peer), 2 * MBIT)


@case("6.1.3", "no stretch of 50 ms holds more than the rate allows", role="send_fixed", spec="12", next=NO_BURSTS,
      should="spread the DATA packets out evenly, so that no 50 ms held more than about 12,500 bytes at 2 Mbit/s")
def no_bursts(t):
    """At 2 Mbit/s, 50 ms are worth 12,500 bytes. The suite looks for the busiest 50 ms of a
    500 kB transfer. It may hold what the rate allows plus a burst of a few packets, and the
    suite adds some room for its own timing: 20,000 bytes at most. A sender that keeps the
    average right but sends in clumps fails here."""
    data = pattern(500_000, seed=3)
    _, peer = transfer(t, data, 2 * MBIT)
    most = busiest_window(peer.data, 0.05)
    t.log(f"the busiest 50 ms held {most} bytes")
    t.check(most <= 20_000, f"{most} bytes arrived within 50 ms, at 2 Mbit/s that should be about 12,500")


@case("6.1.4", "2 Mbit/s means 2 Mbit/s", role="send_fixed", spec="12", next=NOT_SLOWER,
      should="sent the 500 kB at 2 Mbit/s, within 10%, counting every byte of every DATA packet, and exited with status 0")
def rate_2(t):
    """The same measurement as two cases before, now in both directions: the result must be
    within 10% of 2 Mbit/s. A sender that waits a little too long for each packet fails here."""
    data = pattern(500_000)
    testee, peer = transfer(t, data, 2 * MBIT)
    expect_rate(t, peer, 2 * MBIT)
    expect_exit(t, testee, peer, running=SENDER_EXIT)


@case("6.1.5", "8 Mbit/s means 8 Mbit/s", role="send_fixed", spec="12", next=RATE_FROM_ARG,
      should="sent the 2 MB at 8 Mbit/s, within 10%, and exited with status 0")
def rate_8(t):
    """The same measurement at 8 Mbit/s with 2 MB of data. A sender that hard-codes a rate passes
    one of the two cases at best."""
    data = pattern(2_000_000, seed=1)
    testee, peer = transfer(t, data, 8 * MBIT)
    measured = measure(t, peer)
    built_in = abs(measured - 2 * MBIT) <= 0.2 * MBIT
    check_not_faster(t, measured, 8 * MBIT, too_fast=RATE_FROM_ARG if built_in else None)
    check_not_slower(t, measured, 8 * MBIT, too_slow=RATE_FROM_ARG if built_in else None)
    expect_exit(t, testee, peer, running=SENDER_EXIT)


# --- 6.2 sender: the rate through losses and pauses --------------------------

@case("6.2.1", "loss changes what is sent, not how fast", role="send_fixed", spec="7, 12", next=LOSS_NO_SLOWDOWN,
      should="kept sending at 2 Mbit/s, within 10%, retransmissions included, while one transmission in ten was lost")
def rate_under_loss(t):
    """At 2 Mbit/s the suite loses one transmission in ten. The retransmissions have to come out
    of the same budget, and the losses are no reason to slow down: counted over everything the
    testee sends, the rate must still be within 10% of 2 Mbit/s."""
    data = pattern(500_000, seed=2)
    testee, peer = fixed(t, data, 2 * MBIT)
    peer.accept = lambda pkt: pkt.txn % 10 != 5
    get_stream(t, testee, peer, data, 15.0, idle=IDLE,
               incomplete="every lost packet is resent until an ACK covers it, also at a fixed rate (spec 7)")
    expect_rate(t, peer, 2 * MBIT, too_fast=RETRANSMIT_COUNTS, too_slow=LOSS_NO_SLOWDOWN)
    expect_exit(t, testee, peer, running=SENDER_EXIT)


@case("6.2.2", "a pause doesn't earn a burst", role="send_fixed", spec="8, 12", next=NO_SAVING,
      should="sent no more than about 30,000 bytes in the first 30 ms after the limit was raised again")
def no_burst_after_pause(t):
    """At 8 Mbit/s the suite holds the testee at limit=1024 for half a second and then lets it
    go. A sender that saves up sending time while it waits has 500 kB of credit by then and
    sends it all at once. The first 30 ms after the release are worth 30,000 bytes at this rate,
    and no more than 45,000 may arrive."""
    data = pattern(1024 * 1200 + 600_000, seed=4)
    testee, peer = fixed(t, data, 8 * MBIT)
    peer.limit = 1024
    with next_step("a sender stops at the limit the receiver announces and goes on when it moves (spec 8)",
                   "sent the first 1024 packets within 8 s and then waited for the limit to move"):
        if not peer.pump(8.0, lambda: peer.cum >= 1024):
            peer.check_problems()
            t.check_alive()
            raise Fail(f"the first 1024 packets didn't arrive within 8 s: {peer.progress()}")
    peer.pump(0.5)
    before = len(peer.data)
    peer.limit = None
    peer.send_ack()
    released = time.monotonic()
    t.log("the suite raises the limit again")
    get_stream(t, testee, peer, data, 8.0, idle=IDLE)
    after = [pkt for pkt in peer.data[before:] if pkt.at - released <= 0.03]
    arrived = sum(len(pkt.raw) for pkt in after)
    t.log(f"{arrived} bytes arrived in the first 30 ms after the release")
    t.check(arrived <= 45_000, f"{arrived} bytes arrived in the 30 ms after a half-second pause, at 8 Mbit/s that should be about 30,000")
