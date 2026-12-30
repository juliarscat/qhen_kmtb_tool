#!/usr/bin/env python3
"""Persistent raw channel to the live keymaster64 TA on the PS Portal.

The Q-HEN KMTB tool's single device binary `/data/local/tmp/qhen_kmtb` provides
the QSEECom raw-ROP channel and the KMTB K R / K W commands in one process.
This module owns that device process through adb.

The TA-facing wire format is the standard Qualcomm keymaster request:
    LE32 command id + CBOR body
and every request length is rounded up to 64 bytes.  The KeyMint TA rejects
bytes after the CBOR map, so the builders pad inside the map with an
ATTESTATION_CHALLENGE entry the ECB operations ignore.

Only normal keymaster commands are used here (BEGIN / UPDATE / FINISH /
GET_VERSION / GET_KEY_CHARACTERISTICS); the forged blob write is built in
kmprobe_purpose8.py or experiments.
"""
import os
import queue
import random
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import kmcbor as cb

ADB = os.environ.get('ADB', 'adb')
SERIAL = os.environ.get('SERIAL')
WRAPPER = os.environ.get('HAL_SERVE', '/data/local/tmp/hal_serve.sh')
QHEN_KMTB_BIN = os.environ.get('QHEN_KMTB_BIN', '/data/local/tmp/qhen_kmtb')


class ChannelError(RuntimeError):
    pass


class Channel:
    """One persistent TCP bridge to qhen_kmtb's root process on the device.

    adb shell cannot feed a pipe through the DirtyFrag su binary on this Portal
    (su exits when fd 0 is a pipe), so qhen_kmtb `serve PORT` listens on the
    device loopback and we reach it through `adb forward tcp:0 tcp:PORT`.
    """
    def __init__(self, serial=None, wrapper=None, timeout=30, kind='hal', shm=0x80000, rsplen=0x1000):
        self.serial = serial if serial is not None else SERIAL
        if not self.serial:
            raise ChannelError('SERIAL is not configured (set SERIAL or pass --serial)')
        wrapper = wrapper if wrapper is not None else WRAPPER
        self.timeout = timeout
        self.kind = kind
        self.rsplen = rsplen
        self.devport = random.randint(39000, 39999)
        if kind == 'hal':
            rcmd = '%s %d' % (wrapper, self.devport)
        elif kind == 'qsee':
            rcmd = '/data/local/tmp/su 0 -c "%s serve 0x%x %d 0x%x"' % (
                QHEN_KMTB_BIN, shm, self.devport, rsplen)
        else:
            raise ChannelError('unknown channel kind %r' % kind)
        self.p = subprocess.Popen(
            [ADB, '-s', self.serial, 'shell', rcmd],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.q = queue.Queue()
        threading.Thread(target=self._reader, daemon=True).start()
        self._wait_listen()
        out = subprocess.run([ADB, '-s', self.serial, 'forward', 'tcp:0', 'tcp:%d' % self.devport],
                             capture_output=True, text=True, timeout=15)
        if out.returncode != 0:
            self.close()
            raise ChannelError('adb forward failed: %s %s' % (out.stdout, out.stderr))
        self.localport = int(out.stdout.strip().splitlines()[-1].strip())
        self.sock = socket.create_connection(('127.0.0.1', self.localport), timeout=self.timeout)
        self.f = self.sock.makefile('rwb', buffering=0)
        self._wait_ready()

    def _reader(self):
        for line in self.p.stdout:
            self.q.put(line.decode('utf-8', 'replace').rstrip('\r\n'))
        self.q.put(None)

    def _line(self, timeout=None):
        try:
            l = self.q.get(timeout=timeout if timeout is not None else self.timeout)
        except queue.Empty:
            raise ChannelError('no answer from qhen_kmtb within %s s' % self.timeout)
        if l is None:
            raise ChannelError('qhen_kmtb serve exited')
        return l

    def _wait_listen(self):
        for _ in range(200):
            l = self._line(30)
            if l.startswith('LISTEN'):
                return
            if 'failed' in l.lower() or l.startswith('ERR'):
                raise ChannelError('device tool: ' + l)
        raise ChannelError('no LISTEN from qhen_kmtb serve')

    def _wait_ready(self):
        l = self.f.readline().decode('utf-8', 'replace').rstrip('\r\n')
        if not l.startswith('READY'):
            raise ChannelError('expected READY over socket, got %r' % l[:80])

    def send(self, req, timeout=None):
        """Send one raw KeyMint request; return the full response buffer (rsplen bytes)."""
        self.sock.settimeout(timeout if timeout is not None else self.timeout)
        self.f.write((req.hex() + '\n').encode())
        self.f.flush()
        for _ in range(100):
            raw = self.f.readline()
            if not raw:
                raise ChannelError('qhen_kmtb serve closed the socket')
            l = raw.decode('utf-8', 'replace').rstrip('\r\n')
            if l.startswith('RSP '):
                parts = l.split(' ', 5)
                if len(parts) < 6:
                    raise ChannelError('bad RSP line: %r' % l[:80])
                rc = int(parts[1])
                er = int(parts[2])
                if rc != 0:
                    raise ChannelError('QSEECom send_cmd failed rc=%d errno=%d' % (rc, er))
                return bytes.fromhex(parts[5])
            if l.startswith('ERR'):
                raise ChannelError('device tool: ' + l)
        raise ChannelError('no RSP line')

    def raw_rop(self, req, timeout=None):
        """Send an `R <hex>` line to qhen_kmtb: the request is written directly into the
        QSEECom shared buffer at sb, the response area is sb+0x8000, and the server
        returns the first 0x1000 bytes of the shared buffer after the call (`req`)
        plus the response area (`rsp`).  Used for ROP requests whose stack lives in
        the request buffer."""
        self.sock.settimeout(timeout if timeout is not None else self.timeout)
        self.f.write(b'R ' + req.hex().encode() + b'\n')
        self.f.flush()
        reqbuf = None
        for _ in range(100):
            raw = self.f.readline()
            if not raw:
                raise ChannelError('qhen_kmtb raw_rop closed the socket')
            l = raw.decode('utf-8', 'replace').rstrip('\r\n')
            if l.startswith('REQ '):
                reqbuf = bytes.fromhex(l[4:])
            elif l.startswith('RSP '):
                parts = l.split(' ', 5)
                if len(parts) < 6:
                    raise ChannelError('bad RSP line: %r' % l[:80])
                rc = int(parts[1]); er = int(parts[2])
                if rc != 0:
                    raise ChannelError('raw QSEECom send_cmd failed rc=%d errno=%d' % (rc, er))
                return {'req': reqbuf or b'', 'rsp': bytes.fromhex(parts[5]),
                        'status': bytes.fromhex(parts[5])[:0x10]}
            elif l.startswith('ERR'):
                raise ChannelError('qhen_kmtb raw_rop: ' + l)
        raise ChannelError('no RSP line for raw_rop')

    def _kmtb_line(self, line, timeout=None):
        self.sock.settimeout(timeout if timeout is not None else self.timeout)
        self.f.write(line)
        self.f.flush()
        for _ in range(100):
            raw = self.f.readline()
            if not raw:
                raise ChannelError('qhen_kmtb serve closed the socket')
            l = raw.decode('utf-8', 'replace').rstrip('\r\n')
            if l.startswith('ERR'):
                raise ChannelError('device tool: ' + l)
            if l.startswith('KMTB '):
                return l
        raise ChannelError('no KMTB line')

    def kmtb_read(self, timeout=None):
        """Read the 4096-byte KMTB through the ROP server's K R command."""
        l = self._kmtb_line(b'K R\n', timeout=timeout)
        parts = l.split()
        # KMTB R <outer_status> <inner_status> <length> [hex]
        if len(parts) < 5:
            raise ChannelError('bad KMTB R line: %r' % l[:120])
        outer, inner, n = int(parts[2]), int(parts[3]), int(parts[4])
        data = bytes.fromhex(parts[5]) if len(parts) > 5 and n else b''
        return {'outer': outer, 'inner': inner, 'length': n, 'data': data}

    def kmtb_write(self, data, timeout=None):
        """Write KMTB through K W; the server then reads it back via 0x202."""
        if len(data) != 0x1000:
            raise ValueError('KMTB must be exactly 4096 bytes')
        l = self._kmtb_line(b'K W ' + data.hex().encode('ascii') + b'\n', timeout=timeout)
        parts = l.split()
        # KMTB W <w_outer> <w_inner> <r_outer> <r_inner> <length> [readback hex]
        if len(parts) < 7:
            raise ChannelError('bad KMTB W line: %r' % l[:120])
        wo, wi, ro, ri = int(parts[2]), int(parts[3]), int(parts[4]), int(parts[5])
        n = int(parts[6])
        readback = bytes.fromhex(parts[7]) if len(parts) > 7 and n else b''
        return {'write_outer': wo, 'write_inner': wi,
                'read_outer': ro, 'read_inner': ri,
                'length': n, 'readback': readback}

    def close(self):
        try:
            if getattr(self, 'f', None) is not None:
                self.f.write(b'q\n')
                self.f.flush()
                self.f.close()
        except Exception:
            pass
        try:
            if getattr(self, 'sock', None) is not None:
                self.sock.close()
        except Exception:
            pass
        try:
            if getattr(self, 'localport', None):
                subprocess.run([ADB, '-s', self.serial, 'forward', '--remove', 'tcp:%d' % self.localport],
                               capture_output=True, timeout=10)
        except Exception:
            pass
        try:
            self.p.wait(timeout=5)
        except Exception:
            try:
                self.p.kill()
            except Exception:
                pass


def status(rsp):
    return struct.unpack_from('<i', rsp, 0)[0]


def body(rsp):
    ln = struct.unpack_from('<H', rsp, 4)[0]
    raw = rsp[8:8 + ln]
    if not raw:
        return None
    return cb.loads(raw, 0)[0]


def _pad(mk, limit=0x800):
    """mk(k) builds a request with a k-byte ATTESTATION_CHALLENGE pad; return one whose length is 0 mod 64."""
    for k in range(0, limit):
        req = mk(k)
        if len(req) % 64 == 0:
            return req
    raise ChannelError('cannot pad request to 64 bytes')


def begin_req(blob, purpose=0, block_mode=2, padding=64, extra=(), cmd=0x210f):
    U, B, P = cb.uint, cb.bstr, cb.param

    def mk(k):
        ps = [P(cb.PURPOSE, U(purpose)), P(cb.BLOCK_MODE, U(block_mode)), P(cb.PADDING, U(padding))]
        ps += list(extra)
        if k:
            ps.append(P(cb.ATTESTATION_CHALLENGE, B(bytes(k))))
        return struct.pack('<I', cmd) + cb.map_([(U(22), U(len(ps)))] + ps + [(U(23), B(blob))])
    return _pad(mk)


def update_req(hd, data, cmd=0x2111, extra=()):
    U, B, P = cb.uint, cb.bstr, cb.param

    def mk(k):
        ps = list(extra)
        if k:
            ps.append(P(cb.ATTESTATION_CHALLENGE, B(bytes(k))))
        return struct.pack('<I', cmd) + cb.map_([(U(34), U(hd)), (U(22), U(len(ps)))] + ps + [(U(35), B(data))])
    return _pad(mk)


def finish_req(hd, data=b'', cmd=0x2112, extra=()):
    U, B, P = cb.uint, cb.bstr, cb.param

    def mk(k):
        ps = list(extra)
        if k:
            ps.append(P(cb.ATTESTATION_CHALLENGE, B(bytes(k))))
        return struct.pack('<I', cmd) + cb.map_([(U(34), U(hd)), (U(22), U(len(ps)))] + ps + [(U(35), B(data))])
    return _pad(mk)


def getc_req(blob, cmd=0x3109):
    # Existing helper; kept local so callers can import just kmraw.
    return _pad(lambda k: struct.pack('<I', cmd) + cb.map_([(cb.uint(23), cb.bstr(blob))]))


def handle_of(rsp):
    b = body(rsp)
    if isinstance(b, list):
        for k, v in b:
            if k == 34 and isinstance(v, int):
                return v
    return None


if __name__ == '__main__':
    ch = Channel()
    try:
        r = ch.send(bytes.fromhex('00020000'))
        print('GET_VERSION status=%d data=%s' % (status(r), r[4:20].hex()))
    finally:
        ch.close()
