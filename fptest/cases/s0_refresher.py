"""Stage 0: socket refresher. Two small servers, no farpipe yet.

The TCP echo server comes in two groups: first one client at a time (0.1), then several clients
at once (0.3). The UDP echo server (0.2) sits in between because it needs nothing from 0.3.
Group 0.3 is optional: no later stage needs a TCP server for several clients, so `fpt next 0`
leaves it out and `fpt next 0.3` runs it.
"""

import socket
import struct
import time

from ..harness import Fail, next_step, same_bytes, tcp_exchange, tcp_read
from ..registry import case, group

GUIDE = "guide/0-socket-refresher"
BEEJ = "https://beej.us/guide/bgnet/html/"
SOCKET = ("Beej's Guide 5.2: socket()", BEEJ + "#socket")
BIND = ("Beej's Guide 5.3: bind()", BEEJ + "#bind")
LISTEN = ("Beej's Guide 5.5: listen()", BEEJ + "#listen")
ACCEPT = ("Beej's Guide 5.6: accept()", BEEJ + "#acceptthank-you-for-calling-port-3490.")
SENDRECV = ("Beej's Guide 5.7: send() and recv()", BEEJ + "#sendrecv")
CLOSE = ("Beej's Guide 5.9: close() and shutdown()", BEEJ + "#close-and-shutdownget-outta-my-face")
STREAM_SERVER = ("Beej's Guide 6.1: A Simple Stream Server", BEEJ + "#a-simple-stream-server")
SENDALL = ("Beej's Guide 7.4: Handling Partial send()s", BEEJ + "#sendall")
SEND_MAN = ("Beej's Guide 9.21: send(), sendto()", BEEJ + "#sendman")
SENDTO = ("Beej's Guide 5.8: sendto() and recvfrom()", BEEJ + "#sendtorecv")
DATAGRAM = ("Beej's Guide 6.3: Datagram Sockets", BEEJ + "#datagram")
RECV_MAN = ("Beej's Guide 9.18: recv(), recvfrom()", BEEJ + "#recvman")
BLOCKING = ("Beej's Guide 7.1: Blocking", BEEJ + "#blocking")
POLL = ("Beej's Guide 7.2: poll(), synchronous I/O multiplexing", BEEJ + "#poll")
POLL_MAN = ("Beej's Guide 9.17: poll()", BEEJ + "#pollman")

group("0", "Socket refresher")
group("0.1", "TCP echo server: one client at a time", chapter=f"{GUIDE}/0.1-tcp-echo-one-client.org",
      reading=[SOCKET, BIND, LISTEN, ACCEPT, SENDRECV, CLOSE, STREAM_SERVER, SENDALL, SEND_MAN])
group("0.2", "UDP echo server", chapter=f"{GUIDE}/0.2-udp-echo.org",
      reading=[SENDTO, DATAGRAM, RECV_MAN])
group("0.3", "TCP echo server: several clients at once", chapter=f"{GUIDE}/0.3-tcp-echo-several-clients.org",
      reading=[BLOCKING, POLL, POLL_MAN, STREAM_SERVER], optional=True)


def pattern(size, seed=0):
    """Bytes that are easy to tell apart, so a mix-up or an offset shows."""
    block = bytes((index * 7 + seed) % 251 for index in range(251))
    return (block * (size // 251 + 1))[:size]


# --- 0.1 TCP echo server, one client at a time --------------------------------

def tcp_server(t):
    """Start the TCP echo server. Returns (testee, port)."""
    return t.start_server("tcp_echo", socket.SOCK_STREAM)


ECHO_BACK = ("accept the connection, read what the client sends, and send exactly those bytes back on "
             "the same connection")
KEEP_READING = ("TCP carries bytes, not messages: keep reading and echo whatever arrives until the client "
                "closes its side (recv() returns 0); one recv() may return part of a write or several "
                "writes together")
PARTIAL_SEND = ("send() may take only part of what it is given: send the rest until every byte that was read "
                "has gone out, and keep reading while you echo (Beej 7.4)")
CLOSE_AT_EOF = ("when recv() returns 0 the client has finished sending: send whatever is still pending, then "
                "close the client's socket")
NEXT_CLIENT = "after one client leaves, close its socket and wait for the next connection with accept()"
SURVIVE_RESET = ("a failed recv() or send() ends only that client: close its socket and keep serving; a send() "
                 "to a reset connection can raise SIGPIPE, which the flag MSG_NOSIGNAL (or ignoring the "
                 "signal) prevents")
CLOSE_SOCKETS = ("close the client's socket as soon as the client has left: every accepted connection holds a "
                 "descriptor, and the server may hold at most 256 at a time")


@case("0.1.1", "a short message is echoed back", role="tcp_echo", next=ECHO_BACK,
      should="accepted the connection and sent the 13 bytes it received back to the client within 2 s")
def tcp_short(t):
    """The suite connects, sends 13 bytes, and expects exactly those bytes back within 2 s."""
    _, port = tcp_server(t)
    sock = t.tcp_connect(port)
    got, _ = tcp_exchange(t, sock, b"hello farpipe", timeout=2.0)
    same_bytes(t, got, b"hello farpipe")


@case("0.1.2", "TCP is a byte stream: three writes, one echo", role="tcp_echo", next=KEEP_READING,
      should="sent back all 13 bytes of the three writes, in order, within 2 s")
def tcp_stream(t):
    """The suite sends three chunks with 60 ms pauses in between. TCP doesn't preserve message
    boundaries, so all that matters is that every byte comes back in the same order."""
    _, port = tcp_server(t)
    sock = t.tcp_connect(port)
    chunks = [b"one,", b"two,", b"three"]
    for chunk in chunks:
        try:
            sock.sendall(chunk)
        except ConnectionError as error:
            t.log(f"the suite's send failed: {error}")
            break
        t.io("TX", f"{len(chunk)} bytes")
        time.sleep(0.06)
    got = tcp_read(t, sock, 13, 2.0)
    same_bytes(t, got, b"".join(chunks))


@case("0.1.3", "8 MiB comes back intact", role="tcp_echo", next=PARTIAL_SEND,
      should="sent back all 8 MiB, in order, within 20 s")
def tcp_large(t):
    """The suite sends 8 MiB and reads the echo while it's still sending. That's more than the
    socket buffers hold, so the server has to cope with partial reads and writes. Every byte must
    come back, in order, within 20 s."""
    _, port = tcp_server(t)
    sock = t.tcp_connect(port)
    payload = pattern(8 << 20)
    got, _ = tcp_exchange(t, sock, payload, timeout=20.0)
    same_bytes(t, got, payload)


@case("0.1.4", "end of stream: the server flushes the rest, then closes", role="tcp_echo", next=CLOSE_AT_EOF,
      should="sent back all 100,000 bytes and then closed the connection within 3 s of the client's end of stream")
def tcp_half_close(t):
    """The suite sends 100,000 bytes and then shuts down only its write side. The server sees end
    of stream on read. It has to send back whatever is still pending and then close the
    connection, so the suite sees end of stream too, within 3 s."""
    _, port = tcp_server(t)
    sock = t.tcp_connect(port)
    payload = pattern(100_000, seed=3)
    got, eof = tcp_exchange(t, sock, payload, timeout=3.0, close_write=True, expect_eof=True)
    with next_step(PARTIAL_SEND, "sent back all 100,000 bytes, in order"):
        same_bytes(t, got, payload)
    t.check(eof, "the server echoed everything but never closed the connection after end of stream")


@case("0.1.5", "a second client is served after the first one leaves", role="tcp_echo", next=NEXT_CLIENT,
      should="served client B the same way as client A, after A had disconnected")
def tcp_sequential(t):
    """Client A connects, gets its echo, and disconnects. Then client B connects and must get the
    same service. A server that handles one connection and exits fails here."""
    _, port = tcp_server(t)
    for name in (b"client A", b"client B"):
        sock = t.tcp_connect(port)
        got, _ = tcp_exchange(t, sock, name, timeout=2.0)
        same_bytes(t, got, name, what=f"echo for {name.decode()}")
        sock.close()
        time.sleep(0.05)


@case("0.1.6", "a client resetting its connection doesn't take the server down", role="tcp_echo",
      next=SURVIVE_RESET, should="dropped the client that reset its connection, kept running, and served the next client")
def tcp_reset(t):
    """Client A sends 4 MiB, never reads the echo, and then resets the connection (close with
    SO_LINGER 0, so the server gets an RST). The server hits an error on read or write, and
    depending on timing the kernel raises SIGPIPE. It has to drop that client and keep running:
    client B connects afterward and must be served."""
    testee, port = tcp_server(t)
    rude = t.tcp_connect(port)
    rude.setblocking(False)
    payload = pattern(4 << 20)
    sent = 0
    deadline = time.monotonic() + 1.0
    while sent < len(payload) and time.monotonic() < deadline:
        try:
            sent += rude.send(payload[sent:sent + 65536])
        except BlockingIOError:
            time.sleep(0.01)
        except ConnectionError as error:  # the server closed this client already
            t.log(f"the suite's send failed: {error}")
            break
    t.io("TX", f"{sent} bytes, echo left unread")
    rude.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    rude.close()
    t.io("TX", "connection reset")
    time.sleep(0.3)
    t.check(testee.alive(), f"the server went down after a client reset its connection: it {testee.describe_exit()}")
    sock = t.tcp_connect(port)
    got, _ = tcp_exchange(t, sock, b"still there?", timeout=2.0)
    same_bytes(t, got, b"still there?", what="echo for the client that connected after the reset")


@case("0.1.7", "400 clients in a row: sockets get closed", role="tcp_echo", next=CLOSE_SOCKETS,
      should="served 400 clients one after another, closing each client's socket when it left")
def tcp_many(t):
    """400 clients connect one after another. Each gets a short echo and disconnects. The suite
    starts every testee with a limit of 256 open files, so a server that forgets to close a
    departed client's socket runs out of descriptors before the end."""
    _, port = tcp_server(t)
    for index in range(400):
        message = b"client %d" % index
        try:
            with socket.create_connection(("127.0.0.1", port), 2.0) as sock:
                sock.sendall(message)
                got = b""
                while len(got) < len(message):
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    got += chunk
        except OSError as error:
            t.check_alive()
            raise Fail(f"client number {index + 1} failed: {error}") from None
        if got != message:
            raise Fail(f"client number {index + 1} got {len(got)} bytes back, expected {len(message)}")
    t.log("400 clients served")


# --- 0.2 UDP echo ----------------------------------------------------------

UDP_ECHO = ("receive with recvfrom(), which also tells you the sender's address, and send the same bytes back "
            "to that address with sendto() on the same socket")
SAME_SOCKET = ("answer on the socket the datagram arrived on, so the echo comes from the port the server "
               "listens on")
ONE_DATAGRAM = ("one recvfrom() returns one whole datagram: echo each one on its own, with exactly the length "
                "recvfrom() returned")
EMPTY_DATAGRAM = ("with UDP, recvfrom() returning 0 means an empty datagram arrived, not that anything ended: "
                  "send an empty datagram back and keep serving")
BIG_BUFFER = ("receive into a buffer of at least 1472 bytes: the part of a datagram that doesn't fit is cut "
              "off without warning")
REPLY_TO_SENDER = ("reply to the address each datagram came from, not to the address of the first client")


def udp_client(t, port):
    return t.endpoint(peer=("127.0.0.1", port))


def expect_datagram(t, endpoint, want, timeout=1.0, what="echo"):
    got = endpoint.recv(timeout)
    if got is None:
        t.check_alive()
        raise Fail(f"no {what} within {timeout * 1000:.0f} ms")
    raw, addr = got
    if raw != want:
        raise Fail(f"{what} is {len(raw)} bytes, expected {len(want)}" if len(raw) != len(want)
                   else f"{what} is the right length, but its contents don't match")
    return addr


@case("0.2.1", "a datagram is echoed back to its sender", role="udp_echo", next=UDP_ECHO,
      should="sent the 13-byte datagram back to the address it came from within 1 s, from the port it listens on")
def udp_short(t):
    """The suite sends one datagram and expects the same bytes back within 1 s, from the port the
    server is listening on."""
    _, port = t.start_server("udp_echo", socket.SOCK_DGRAM)
    client = udp_client(t, port)
    client.send(b"hello farpipe")
    addr = expect_datagram(t, client, b"hello farpipe")
    t.check(addr[1] == port, f"the echo came from port {addr[1]}, expected the server's port {port}", SAME_SOCKET)


@case("0.2.2", "UDP preserves message boundaries: four datagrams, four echoes", role="udp_echo",
      next=ONE_DATAGRAM, should="sent back four datagrams of 1, 10, 100, and 1000 bytes, one for each it received")
def udp_boundaries(t):
    """The suite sends datagrams of 1, 10, 100, and 1000 bytes. Unlike TCP, UDP delivers each
    datagram as a unit, so four datagrams with the same sizes and contents must come back."""
    _, port = t.start_server("udp_echo", socket.SOCK_DGRAM)
    client = udp_client(t, port)
    for index, size in enumerate((1, 10, 100, 1000)):
        message = pattern(size, seed=index)
        client.send(message)
        expect_datagram(t, client, message, what=f"echo of the {size}-byte datagram")


@case("0.2.3", "an empty datagram is still a datagram", role="udp_echo", next=EMPTY_DATAGRAM,
      should="sent back an empty datagram for the empty one, and then answered the next datagram too")
def udp_empty(t):
    """The suite sends a 0-byte datagram. With UDP, a return value of 0 from recvfrom() is a valid
    datagram, not end of stream. An empty datagram must come back, and the server must still
    answer the next one."""
    _, port = t.start_server("udp_echo", socket.SOCK_DGRAM)
    client = udp_client(t, port)
    client.send(b"")
    expect_datagram(t, client, b"", what="echo of the empty datagram")
    client.send(b"after")
    expect_datagram(t, client, b"after", what="echo of the datagram after the empty one")


@case("0.2.4", "1472 bytes come back in full", role="udp_echo", next=BIG_BUFFER,
      should="sent back all 1472 bytes of the datagram in one datagram")
def udp_full_size(t):
    """1472 bytes is the largest UDP payload that fits in a 1500-byte Ethernet frame over IPv4.
    The echo must contain all 1472 bytes. A receive buffer that's too small silently truncates
    the rest."""
    _, port = t.start_server("udp_echo", socket.SOCK_DGRAM)
    client = udp_client(t, port)
    message = pattern(1472, seed=9)
    client.send(message)
    expect_datagram(t, client, message)


@case("0.2.5", "two clients, each gets its own echo", role="udp_echo", next=REPLY_TO_SENDER,
      should="sent each client's three datagrams back to that client, and none to the other")
def udp_two_clients(t):
    """Two of the suite's sockets take turns sending. A UDP server has one socket for everyone and
    has to reply to the address each datagram came from. Each socket must receive exactly its own
    three datagrams and none of the other's."""
    _, port = t.start_server("udp_echo", socket.SOCK_DGRAM)
    first, second = udp_client(t, port), udp_client(t, port)
    for round_number in range(3):
        first.send(b"A%d" % round_number)
        second.send(b"B%d" % round_number)
    for name, client in ((b"A", first), (b"B", second)):
        got = sorted(raw for raw, _ in iter(lambda: client.recv(0.3), None))
        want = [name + b"%d" % number for number in range(3)]
        t.check(got == want, f"client {name.decode()} received {got}, expected {want}")


# --- 0.3 TCP echo server, several clients at once ------------------------------

WATCH_ALL = ("don't wait on one client while another has data: watch the listening socket and every connected "
             "client at the same time, for example with poll(), and read only from a socket that has data; "
             "serving each client in its own process works too")
KEEP_WATCHING = ("a client stays among the watched sockets until it leaves: serving one client must not drop "
                 "the other")
FORGET_DEPARTED = ("when a client leaves (recv() returns 0 or fails), close its socket and stop watching it, "
                   "and keep watching every other client")
WATCH_MANY = ("watch every connected client, however many there are, and send each echo back on the "
              "connection its bytes came from")


def echo_check(t, sock, message, what, timeout=1.0):
    """Send `message` on `sock` and insist on getting exactly it back within `timeout` seconds."""
    got, _ = tcp_exchange(t, sock, message, timeout=timeout)
    same_bytes(t, got, message, what=what)


@case("0.3.1", "a second client is served while the first one sits idle", role="tcp_echo", next=WATCH_ALL,
      should="echoed the second client's 6 bytes within 1 s, while the first client was connected and silent")
def tcp_parallel(t):
    """Client A connects and stays quiet. Client B connects and sends. B must get its echo within
    1 s even though A is still connected and idle. A server that's blocked in read() on A can't do
    this."""
    _, port = tcp_server(t)
    t.tcp_connect(port)
    time.sleep(0.1)
    second = t.tcp_connect(port)
    echo_check(t, second, b"from B", "echo for the second client (while the first one sits idle)")


@case("0.3.2", "the idle client is served afterward, and both stay served", role="tcp_echo",
      next=KEEP_WATCHING, should="echoed the first client's bytes after the second client was served, and then "
                                 "kept answering both, each within 1 s")
def tcp_parallel_both(t):
    """As in 0.3.1, but then A sends too and must get its echo within 1 s. After that, B and A
    send once more, in that order, and each gets its echo."""
    _, port = tcp_server(t)
    first = t.tcp_connect(port)
    time.sleep(0.1)
    second = t.tcp_connect(port)
    with next_step(WATCH_ALL, "echoed the second client's bytes within 1 s while the first one sat idle"):
        echo_check(t, second, b"from B", "echo for the second client (while the first one sits idle)")
    echo_check(t, first, b"from A", "echo for the first client")
    echo_check(t, second, b"B again", "second echo for the second client")
    echo_check(t, first, b"A again", "second echo for the first client")


@case("0.3.3", "a client leaving doesn't disturb the others", role="tcp_echo", next=FORGET_DEPARTED,
      should="kept serving the remaining client after the other one left, and served a new client after that")
def tcp_parallel_leave(t):
    """Clients A and B are connected, and both have had an echo. A disconnects. B must still get
    its echo, a new client C must be served, and B once more after that, each within 1 s."""
    testee, port = tcp_server(t)
    first = t.tcp_connect(port)
    second = t.tcp_connect(port)
    with next_step(WATCH_ALL, "echoed each of two connected clients within 1 s"):
        echo_check(t, first, b"from A", "echo for client A")
        echo_check(t, second, b"from B", "echo for client B")
    first.close()
    t.io("TX", "client A closed its connection")
    time.sleep(0.1)
    t.check(testee.alive(), f"the server went down after a client left: it {testee.describe_exit()}")
    echo_check(t, second, b"B after A left", "echo for client B after A left")
    third = t.tcp_connect(port)
    echo_check(t, third, b"from C", "echo for client C, who connected after A left")
    echo_check(t, second, b"B once more", "echo for client B after C connected")


@case("0.3.4", "five clients at once, each gets its own echo", role="tcp_echo", next=WATCH_MANY,
      should="echoed each of five connected clients within 1 s, in whatever order they sent, each on its own "
             "connection")
def tcp_parallel_five(t):
    """Five clients connect and stay connected. They send one at a time, in reverse order of
    connecting, and each must get its own echo. Then all five send before the suite reads any
    echo, and each must get exactly its own bytes back."""
    _, port = tcp_server(t)
    clients = [t.tcp_connect(port) for _ in range(5)]
    for number in reversed(range(5)):
        echo_check(t, clients[number], b"client %d" % number, f"echo for client {number + 1}")
    for number, sock in enumerate(clients):
        try:
            sock.sendall(b"all %d" % number)
        except ConnectionError as error:
            t.check_alive()
            raise Fail(f"the suite couldn't send to client {number + 1}: {error}") from None
    t.io("TX", "a message on each of the five connections")
    for number, sock in enumerate(clients):
        got = tcp_read(t, sock, len(b"all %d" % number), 1.0)
        same_bytes(t, got, b"all %d" % number, what=f"echo for client {number + 1} when all five sent at once")
