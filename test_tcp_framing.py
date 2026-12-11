# -*- coding: utf-8 -*-
"""
Regression tests for DNS TCP request framing in dnslib.server.DNSHandler.

Covers the fixes for:

  * A length-prefixed TCP request whose declared length is not fully
    received before the connection ends must never be parsed or handed
    to the resolver.
  * Several complete queries pipelined on a single TCP connection are
    each answered exactly once, correlated by transaction id.
  * Arbitrary segmentation of the byte stream (including split length
    prefixes and frames split across recv boundaries) must not affect
    request boundaries.
  * The per-connection receive staging buffer only retains the bytes of
    the frame currently being assembled (plus any already-received
    bytes belonging to the next frame); answered frames are not kept.

These tests use real loopback TCP sockets and a DNSServer on an
ephemeral port.
"""

from __future__ import print_function

import socket
import struct
import threading
import time

import pytest

from dnslib import DNSRecord, DNSHeader, DNSQuestion, QTYPE
from dnslib.server import DNSServer, BaseResolver, DNSLogger


class RecordingResolver(BaseResolver):
    """Resolver that records every request it is handed."""

    def __init__(self):
        self.ids = []
        self.names = []
        self._lock = threading.Lock()

    def resolve(self, request, handler):
        with self._lock:
            self.ids.append(request.header.id)
            self.names.append(str(request.q.qname))
        # Minimal valid NOERROR reply echoing the question (and thus id)
        return request.reply()


class RecordingLogger(DNSLogger):
    """Logger that captures truncation/error events."""

    def __init__(self):
        # Enable the hooks we override; default hooks (request/reply/...)
        # are irrelevant here.
        super(RecordingLogger, self).__init__(
            log="recv,send,error", prefix=False, logf=lambda msg: None)
        self.errors = []
        self.recv_frames = []
        self.sent_frames = []

    def log_error(self, handler, e):
        self.errors.append(str(e))

    def log_recv(self, handler, data):
        self.recv_frames.append(bytes(data))

    def log_send(self, handler, data):
        self.sent_frames.append(bytes(data))


@pytest.fixture
def tcp_server():
    resolver = RecordingResolver()
    logger = RecordingLogger()
    server = DNSServer(resolver, address="127.0.0.1", port=0,
                        tcp=True, logger=logger)
    server.start_thread()
    try:
        yield server, resolver, logger
    finally:
        server.stop()
        server.server.server_close()


def port_of(server):
    return server.server.server_address[1]


def framed_query(qid, name="example.com.", qtype=QTYPE.A):
    """Return (full TCP frame with 2-byte length prefix, bare DNS msg)."""
    record = DNSRecord(header=DNSHeader(id=qid),
                      q=DNSQuestion(name, qtype))
    msg = record.pack()
    return struct.pack("!H", len(msg)) + msg, msg


def connect(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect(("127.0.0.1", port))
    return sock


def recv_exact(sock, size):
    """Read exactly size bytes; return whatever arrived on EOF/timeout."""
    chunks = []
    remaining = size
    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
        except socket.timeout:
            break
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(sock):
    """Read one length-prefixed DNS response; return DNSRecord or None."""
    header = recv_exact(sock, 2)
    if len(header) != 2:
        return None
    (length,) = struct.unpack("!H", header)
    body = recv_exact(sock, length)
    if len(body) != length:
        return None
    return DNSRecord.parse(body)


def wait_for(predicate, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


# ---------------------------------------------------------------------------
# Multiple queries on one connection
# ---------------------------------------------------------------------------

def test_two_queries_pipelined_on_one_connection(tcp_server):
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    try:
        frame1, _ = framed_query(0x1111, "one.example.")
        frame2, _ = framed_query(0x2222, "two.example.")
        # Both frames arrive in a single write / TCP segment
        sock.sendall(frame1 + frame2)

        reply1 = read_frame(sock)
        reply2 = read_frame(sock)

        assert reply1 is not None and reply2 is not None
        assert reply1.header.id == 0x1111
        assert str(reply1.q.qname) == "one.example."
        assert reply2.header.id == 0x2222
        assert str(reply2.q.qname) == "two.example."

        assert wait_for(lambda: len(resolver.ids) == 2)
        # Each complete query reached the resolver exactly once, in order
        assert resolver.ids == [0x1111, 0x2222]
        assert resolver.names == ["one.example.", "two.example."]
        # Each frame was logged as a separate received DNS message
        assert [len(f) for f in logger.recv_frames] == [
            len(frame1) - 2, len(frame2) - 2]
    finally:
        sock.close()


def test_many_queries_same_connection_each_answered_once(tcp_server):
    server, resolver, logger = tcp_server
    count = 7
    sock = connect(port_of(server))
    try:
        frames = []
        ids = []
        for i in range(count):
            qid = 0x3000 + i
            ids.append(qid)
            frame, _ = framed_query(qid, "q%d.example." % i)
            frames.append(frame)
        sock.sendall(b"".join(frames))

        replies = [read_frame(sock) for _ in range(count)]
        assert all(r is not None for r in replies)
        assert [r.header.id for r in replies] == ids

        assert wait_for(lambda: len(resolver.ids) == count)
        assert resolver.ids == ids
    finally:
        sock.close()


def test_identical_query_twice_gets_two_responses(tcp_server):
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    try:
        frame, _ = framed_query(0x4242, "same.example.")
        sock.sendall(frame + frame)
        reply1 = read_frame(sock)
        reply2 = read_frame(sock)
        assert reply1 is not None and reply2 is not None
        assert reply1.header.id == 0x4242
        assert reply2.header.id == 0x4242
        assert wait_for(lambda: len(resolver.ids) == 2)
        assert resolver.ids == [0x4242, 0x4242]
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Input segmentation
# ---------------------------------------------------------------------------

def test_single_query_delivered_one_byte_at_a_time(tcp_server):
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    try:
        frame, _ = framed_query(0x5151, "bytewise.example.")
        for byte in frame:
            sock.sendall(bytes([byte]))
            time.sleep(0.002)
        reply = read_frame(sock)
        assert reply is not None
        assert reply.header.id == 0x5151
        assert str(reply.q.qname) == "bytewise.example."
        assert wait_for(lambda: resolver.ids == [0x5151])
    finally:
        sock.close()


def test_split_prefix_and_payload_chunks(tcp_server):
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    try:
        frame, _ = framed_query(0x6262, "chunks.example.")
        # Split: first byte of length prefix, rest of prefix + first half
        # of payload, remainder.
        cuts = [1, 3, len(frame) - 4]
        pos = 0
        for cut in cuts:
            sock.sendall(frame[pos:cut])
            pos = cut
            time.sleep(0.02)
        sock.sendall(frame[pos:])
        reply = read_frame(sock)
        assert reply is not None
        assert reply.header.id == 0x6262
        assert wait_for(lambda: resolver.ids == [0x6262])
    finally:
        sock.close()


def test_first_frame_answered_before_second_completes(tcp_server):
    """
    Frame 1 is complete and answered while frame 2 is only partially
    received; the staged partial bytes must be retained and completed
    by later reads.
    """
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    try:
        frame1, _ = framed_query(0x7171, "first.example.")
        frame2, _ = framed_query(0x7272, "second.example.")

        sock.sendall(frame1)
        time.sleep(0.1)
        # Only the first 3 bytes of frame 2 (part of the length prefix
        # plus one payload byte).
        sock.sendall(frame2[:3])
        time.sleep(0.1)

        reply1 = read_frame(sock)
        assert reply1 is not None
        assert reply1.header.id == 0x7171

        # Complete frame 2 with the remaining bytes
        sock.sendall(frame2[3:])
        reply2 = read_frame(sock)
        assert reply2 is not None
        assert reply2.header.id == 0x7272
        assert str(reply2.q.qname) == "second.example."

        assert wait_for(lambda: len(resolver.ids) == 2)
        assert resolver.ids == [0x7171, 0x7272]
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Truncated / incomplete frames at EOF
# ---------------------------------------------------------------------------

def test_incomplete_frame_at_eof_is_not_parsed(tcp_server):
    """
    Length prefix declares a frame longer than the valid query bytes
    actually sent; the connection ends before the declared length is
    reached.  The partial frame must not reach the parser/resolver and
    no response may be sent.
    """
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    try:
        _, valid_msg = framed_query(0xCCCC, "partial.example.")
        # Declare 50 bytes more than the payload we actually send
        sock.sendall(struct.pack("!H", len(valid_msg) + 50) + valid_msg)
        sock.shutdown(socket.SHUT_WR)

        # Server must close the connection without sending any response
        sock.settimeout(5)
        data = sock.recv(4096)
        assert data == b"", "expected no response and clean EOF, got %r" % data

        assert wait_for(lambda: len(logger.errors) > 0)
        assert any("Truncated" in e for e in logger.errors)
        # The incomplete request must never have reached the resolver
        assert resolver.ids == []
        assert logger.recv_frames == []
    finally:
        sock.close()


def test_partial_length_prefix_at_eof_is_not_parsed(tcp_server):
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    try:
        # Only a single byte of the 2-byte length prefix arrives
        sock.sendall(b"\x00")
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(5)
        assert sock.recv(4096) == b""
        assert wait_for(lambda: len(logger.errors) > 0)
        assert any("Truncated" in e for e in logger.errors)
        assert resolver.ids == []
    finally:
        sock.close()


def test_complete_query_then_incomplete_frame_answers_only_first(tcp_server):
    """
    A complete legal query followed by an incomplete frame: exactly the
    complete query gets one response (its own id); the trailing partial
    frame is discarded at EOF and never parsed.
    """
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    try:
        frame1, _ = framed_query(0xAAAA, "complete.example.")
        _, valid_msg2 = framed_query(0xBBBB, "trailing.example.")
        partial2 = struct.pack("!H", len(valid_msg2) + 100) + valid_msg2

        sock.sendall(frame1 + partial2)
        sock.shutdown(socket.SHUT_WR)

        reply1 = read_frame(sock)
        assert reply1 is not None
        assert reply1.header.id == 0xAAAA
        assert str(reply1.q.qname) == "complete.example."

        # No second response; server closes after the incomplete frame EOF
        sock.settimeout(5)
        assert sock.recv(4096) == b""

        assert wait_for(lambda: len(logger.errors) > 0)
        assert any("Truncated" in e for e in logger.errors)
        assert resolver.ids == [0xAAAA]
        assert len(logger.recv_frames) == 1
    finally:
        sock.close()


def test_clean_close_without_data_is_quiet(tcp_server):
    """Connect and close immediately: no resolver call, no error noise."""
    server, resolver, logger = tcp_server
    sock = connect(port_of(server))
    sock.close()
    # Give the handler thread a moment to observe EOF
    time.sleep(0.3)
    assert resolver.ids == []
    assert logger.errors == []
    assert logger.recv_frames == []


# ---------------------------------------------------------------------------
# UDP path remains functional (no regression)
# ---------------------------------------------------------------------------

def test_udp_query_still_works(tcp_server):
    # tcp_server fixture builds a TCP server; build a UDP one separately
    resolver = RecordingResolver()
    logger = RecordingLogger()
    server = DNSServer(resolver, address="127.0.0.1", port=0,
                       tcp=False, logger=logger)
    server.start_thread()
    try:
        port = server.server.server_address[1]
        q = DNSRecord.question("udp.example.", "A")
        packet = q.send("127.0.0.1", port, tcp=False, timeout=5)
        reply = DNSRecord.parse(packet)
        assert reply.header.id == q.header.id
        assert wait_for(lambda: resolver.ids == [q.header.id])
    finally:
        server.stop()
        server.server.server_close()
