"""Minimal CBOR encoder + request builders for the keymaster TA's "KM_NEW" / KEYMINT commands.

The TA's deserialiser (sub_3E34C / sub_3E1A4 and the sub_3Fxxx helpers) reads CBOR:
  * a request is a MAP whose entries are numbered fields:  22 -> number of key parameters that follow,
    each key parameter being one more map entry whose KEY is the keymaster Tag constant as an integer
    and whose value is the parameter value (plain uint / negative int / byte string / array of enums);
  * Tag constants are the keymaster3 Tag values: type in the top nibble (1 ENUM, 2 ENUM_REP, 3 UINT,
    4 UINT_REP, 5 ULONG, 6 DATE_TIME, 7 BOOLEAN, 8 BIGNUM, 9 BYTES, 0xA ULONG_REP) and the tag number in the
    low bits; constants of the types from 8 up are negative as 32-bit ints and travel as CBOR negative ints.
  * list-valued tags (PURPOSE, BLOCK_MODE, ...) are repeated entries with the same key, one value each.
"""
import struct


def head(major, v):
    m = major << 5
    if v < 24:
        return bytes([m | v])
    if v < 0x100:
        return bytes([m | 24, v])
    if v < 0x10000:
        return bytes([m | 25]) + v.to_bytes(2, 'big')
    if v < 1 << 32:
        return bytes([m | 26]) + v.to_bytes(4, 'big')
    return bytes([m | 27]) + v.to_bytes(8, 'big')


def uint(v):
    return head(0, v)


def nint(v):
    return head(1, -1 - v)


def bstr(b):
    return head(2, len(b)) + b


def tstr(s):
    return head(3, len(s)) + s.encode()


def array(items):
    return head(4, len(items)) + b''.join(items)


def map_(pairs):
    return head(5, len(pairs)) + b''.join(k + v for k, v in pairs)


def tag(n, item):
    return head(6, n & ((1 << 64) - 1)) + item


def simple(v):
    return bytes([0xE0 | v]) if v < 24 else bytes([0xF8, v])


def sint(v):
    """Tag constant as the TA compares it (sign-extended 32-bit)."""
    return uint(v & ((1 << 64) - 1)) if v >= 0 else uint(v & 0xFFFFFFFFFFFFFFFF)


# Tag constants: (TagType << 28) | tag number, the keymaster3 / 4 numbering the TA compares against
# (sub_2D270 and serializeKeyBlobKm41).  Types from 8 up make the constant negative as a 32-bit int.
ENUM, ENUM_REP, UINT, UINT_REP, ULONG, DATETIME, BOOLEAN, BIGNUM, BYTES, ULONG_REP = 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xA


def T(typ, n):
    v = (typ << 28) | n
    return v - (1 << 32) if v & 0x80000000 else v


PURPOSE = T(ENUM_REP, 1)
ALGORITHM = T(ENUM, 2)
KEY_SIZE = T(UINT, 3)
BLOCK_MODE = T(ENUM_REP, 4)
DIGEST = T(ENUM_REP, 5)
PADDING = T(ENUM_REP, 6)
CALLER_NONCE = T(BOOLEAN, 7)
MIN_MAC_LENGTH = T(UINT, 8)
EC_CURVE = T(ENUM, 10)
RSA_PUBLIC_EXPONENT = T(ULONG, 200)
INCLUDE_UNIQUE_ID = T(BOOLEAN, 202)
ROLLBACK_RESISTANCE = T(BOOLEAN, 303)
EARLY_BOOT_ONLY = T(BOOLEAN, 305)
ACTIVE_DATETIME = T(DATETIME, 400)
MAX_USES_PER_BOOT = T(UINT, 404)
USER_SECURE_ID = T(ULONG_REP, 502)
NO_AUTH_REQUIRED = T(BOOLEAN, 503)
USER_AUTH_TYPE = T(ENUM, 504)
AUTH_TIMEOUT = T(UINT, 505)
APPLICATION_ID = T(BYTES, 601)
APPLICATION_DATA = T(BYTES, 700)
CREATION_DATETIME = T(DATETIME, 701)
OS_VERSION = T(UINT, 705)
OS_PATCH_LEVEL = T(UINT, 706)
ATTESTATION_CHALLENGE = T(BYTES, 708)
ATTESTATION_APPLICATION_ID = T(BYTES, 709)
VENDOR_PATCH_LEVEL = T(UINT, 718)
BOOT_PATCH_LEVEL = T(UINT, 719)
CERTIFICATE_SERIAL = T(BIGNUM, 1001)
CERTIFICATE_SUBJECT = T(BIGNUM, 1004)      # checked against sub_2D270: -1879047185 = 0x90000207 -> BYTES | 519?

ALL_TAGS = [T(ENUM_REP, 1), T(ENUM, 2), T(UINT, 3), T(ENUM_REP, 4), T(ENUM_REP, 5), T(ENUM_REP, 6), T(BOOLEAN, 7), T(UINT, 8),
            T(ENUM, 10), T(ULONG, 200), T(BOOLEAN, 202), T(ENUM_REP, 203), T(BOOLEAN, 302), T(BOOLEAN, 303), T(BOOLEAN, 305),
            T(DATETIME, 400), T(DATETIME, 401), T(DATETIME, 402), T(UINT, 403), T(UINT, 404), T(UINT, 405), T(UINT, 501),
            T(ULONG_REP, 502), T(BOOLEAN, 503), T(ENUM, 504), T(UINT, 505), T(BOOLEAN, 506), T(BOOLEAN, 507), T(BOOLEAN, 508),
            T(BOOLEAN, 509), T(BYTES, 601), T(BYTES, 700), T(DATETIME, 701), T(ENUM, 702), T(UINT, 705), T(UINT, 706),
            T(BYTES, 707), T(BYTES, 708), T(BYTES, 709), T(BIGNUM, 1001), T(UINT, 1010), T(UINT, 1405), T(UINT, 1406),
            T(UINT, 1418), T(ENUM_REP, 26), T(UINT, 301), T(UINT, 1010)]


def tagkey(tag_const):
    """The Tag constant as a CBOR integer (negative for the types from 8 up, as the TA compares it)."""
    return uint(tag_const) if tag_const >= 0 else head(1, ~tag_const)


def param(tag_const, value):
    """One key parameter as a map entry: { Tag constant: value }."""
    return (tagkey(tag_const), value)


def req(cmd, body):
    return struct.pack('<I', cmd) + body


def gen_key(params, os_version=None, patch=None):
    """GENERATE_KEY (0x2108): {22: n, <params>, 52?: [...], 53?: [...]}"""
    pairs = [(uint(22), uint(len(params)))]
    for tc, v in params:
        pairs.append(param(tc, v))
    if os_version is not None:
        pairs.append((uint(52), array([uint(x) for x in os_version])))
    if patch is not None:
        pairs.append((uint(53), array([uint(x) for x in patch])))
    return req(0x2108, map_(pairs))


# ------------------------------------------------------------------------ decoder (for responses and seeds)
def loads(b, pos=0):
    """Decode one CBOR item from b at pos.  Returns (value, new position)."""
    ib = b[pos]
    major, ai = ib >> 5, ib & 0x1F
    pos += 1
    if ai < 24:
        arg = ai
    elif ai in (24, 25, 26, 27):
        n = 1 << (ai - 24)
        arg = int.from_bytes(b[pos:pos + n], 'big')
        pos += n
    else:
        raise ValueError('indefinite / reserved at %d' % pos)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        v = b[pos:pos + arg]
        return (v if major == 2 else v.decode('latin1')), pos + arg
    if major == 4:
        out = []
        for _ in range(arg):
            v, pos = loads(b, pos)
            out.append(v)
        return out, pos
    if major == 5:
        out = []
        for _ in range(arg):
            k, pos = loads(b, pos)
            v, pos = loads(b, pos)
            out.append((k, v))
        return out, pos
    if major == 6:
        v, pos = loads(b, pos)
        return ('tag', arg, v), pos
    if major == 7:
        return ('simple', arg), pos
    raise ValueError('major %d' % major)


def parse_response(cmd, rsp):
    """(status, declared length, CBOR body) of a KM_NEW response; body is None if it does not parse."""
    st, ln = struct.unpack_from('<iH', rsp, 0)
    body = None
    if st == 0:
        try:
            body, end = loads(rsp, 8)
        except Exception:
            body = None
    return st, ln, body
