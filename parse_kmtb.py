#!/usr/bin/env python3
"""Parse a Qualcomm KMTB dump (ANDROID-BOOT! DeviceInfo).

Layout follows Qualcomm ABL QcomModulePkg/Include/Library/DeviceInfo.h,
built for aarch64 without AUTO_VIRT_ABL:

    0x000  magic[13]                    "ANDROID-BOOT!"
    0x00d  is_unlocked                  u8
    0x00e  is_unlock_critical           u8
    0x00f  is_charger_screen_enabled    u8
    0x010  bootloader_version[64]       char
    0x050  radio_version[64]            char
    0x090  verity_mode                  u8 (1=enforcing, 0=logging)
    0x091  reserved[3]
    0x094  user_public_key_length       u32
    0x098  user_public_key[2048]
    0x898  rollback_index[32]           u64
    0x998  persistent_value[8]          each 0x5e bytes:
             +0x00 in_use (u16), +0x02 name_size (u16), +0x04 value_size (u16),
             +0x06 name[56], +0x3e value[32]
    0xc88  GoldenSnapshot                u64 (UINTN on aarch64)
    0xc90  AudioFramework[16]            char
    0xca0  FdrFlag                       u8
    0xca1  padding[3]
    0xca4  FrsSecLen                     u32
    0xca8  FrsSec[32]
    0xcc8  end of DeviceInfo structure (0x1000-byte RPMB half-sector block)

The older public PoC's DeviceInfo stopped at 0xca8 and called 0xca0
``ipc_logging_enabled``; the first 0xca8 bytes are identical, the newer
header extends the struct with FdrFlag/padding/FrsSecLen/FrsSec.

Usage:
    python -I parse_kmtb.py [FILE] [--json] [--hex] [--compare RAW_FILE]
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

DEFAULT_FILE = 'kmtb_via_keymaster.bin'
KMTB_STATE_BYTES = 0x1000
STRUCT_SIZE = 0xCC8
PERSISTENT_COUNT = 8
PERSISTENT_SIZE = 0x5E
ROLLBACK_COUNT = 32
MAX_USER_KEY = 2048
FR_SEC_SIZE = 32

assert struct.calcsize('<HHH56s32s') == PERSISTENT_SIZE
assert struct.calcsize('<32Q') == 32 * 8


def cstr(raw):
    """Decode a NUL-terminated ASCII/UTF-8 fixed string without hiding bad bytes."""
    if raw is None:
        return None
    cut = raw.split(b'\0', 1)[0]
    return cut.decode('utf-8', 'backslashreplace')


def is_all_zero(raw):
    return raw is not None and all(b == 0 for b in raw)


def raw_hex(raw):
    return None if raw is None else raw.hex()


def nonzero_ranges(data):
    ranges = []
    start = None
    for i, b in enumerate(data):
        if b and start is None:
            start = i
        elif not b and start is not None:
            ranges.append([start, i - 1])
            start = None
    if start is not None:
        ranges.append([start, len(data) - 1])
    return ranges


def ascii_runs(data, minimum=4):
    out = []
    i = 0
    while i < len(data):
        if 0x20 <= data[i] <= 0x7e:
            j = i + 1
            while j < len(data) and 0x20 <= data[j] <= 0x7e:
                j += 1
            if j - i >= minimum:
                out.append({'offset': i, 'length': j - i,
                            'text': data[i:j].decode('ascii')})
            i = j
        else:
            i += 1
    return out


def parse(buf):
    n = len(buf)
    errors = []

    def field(off, size):
        if off + size > n:
            return None
        return buf[off:off + size]

    def u8(off):
        b = field(off, 1)
        return None if b is None else b[0]

    def u16(off):
        b = field(off, 2)
        return None if b is None else struct.unpack('<H', b)[0]

    def u32(off):
        b = field(off, 4)
        return None if b is None else struct.unpack('<I', b)[0]

    def u64(off):
        b = field(off, 8)
        return None if b is None else struct.unpack('<Q', b)[0]

    p = {
        'file_size': n,
        'sha256': hashlib.sha256(buf).hexdigest(),
        'magic': field(0, 13).decode('ascii', 'backslashreplace') if field(0, 13) is not None else None,
        'magic_hex': raw_hex(field(0, 13)),
        'is_unlocked': u8(0x00d),
        'is_unlock_critical': u8(0x00e),
        'is_charger_screen_enabled': u8(0x00f),
        'bootloader_version_raw_hex': raw_hex(field(0x010, 64)),
        'bootloader_version': cstr(field(0x010, 64)),
        'radio_version_raw_hex': raw_hex(field(0x050, 64)),
        'radio_version': cstr(field(0x050, 64)),
        'verity_mode': u8(0x090),
        'verity_mode_name': ({0: 'logging', 1: 'enforcing'}.get(u8(0x090), 'reserved/unknown')
                             if u8(0x090) is not None else None),
        'reserved_0x091': raw_hex(field(0x091, 3)),
        'user_public_key_length': u32(0x094),
        'user_public_key': None,
        'user_public_key_slot_hex': raw_hex(field(0x098, MAX_USER_KEY)) if n >= 0x098 + MAX_USER_KEY else None,
        'user_public_key_slot_nonzero': (sum(1 for b in field(0x098, MAX_USER_KEY) if b)
                                         if field(0x098, MAX_USER_KEY) is not None else None),
        'rollback_index': None,
        'persistent_value': [],
        'golden_snapshot': u64(0xC88),
        'golden_snapshot_hex': raw_hex(field(0xC88, 8)),
        'audio_framework_raw_hex': raw_hex(field(0xC90, 16)),
        'audio_framework': cstr(field(0xC90, 16)),
        'fdr_flag': u8(0xCA0),
        'padding_0xca1': raw_hex(field(0xCA1, 3)),
        'frs_sec_len': u32(0xCA4),
        'frs_sec_slot_hex': raw_hex(field(0xCA8, FR_SEC_SIZE)),
        'frs_sec': None,
        'tail_start': STRUCT_SIZE,
        'tail_length': max(0, n - STRUCT_SIZE),
        'tail_nonzero': (sum(1 for b in buf[STRUCT_SIZE:] if b) if n > STRUCT_SIZE else 0),
        'tail_hex': raw_hex(buf[STRUCT_SIZE:]) if n > STRUCT_SIZE and any(buf[STRUCT_SIZE:]) else None,
        'errors': errors,
    }

    if n != KMTB_STATE_BYTES:
        errors.append('file size is %d, expected KMTB_STATE_BYTES=%d' % (n, KMTB_STATE_BYTES))
    if p['magic'] != 'ANDROID-BOOT!':
        errors.append('bad magic at offset 0')
    if p['verity_mode'] not in (0, 1):
        errors.append('verity_mode has non-boolean value %r' % p['verity_mode'])

    pk_len = p['user_public_key_length']
    if pk_len is not None:
        pk_slot = field(0x098, MAX_USER_KEY)
        if pk_len > MAX_USER_KEY:
            errors.append('user_public_key_length %d exceeds %d' % (pk_len, MAX_USER_KEY))
        elif pk_slot is not None:
            p['user_public_key'] = pk_slot[:pk_len].hex()
            if pk_len and any(pk_slot[pk_len:]):
                errors.append('bytes after user_public_key_length are non-zero')
    else:
        errors.append('user_public_key_length is truncated')

    if n >= 0x898 + ROLLBACK_COUNT * 8:
        rb = list(struct.unpack_from('<32Q', buf, 0x898))
        p['rollback_index'] = rb
        p['rollback_index_hex'] = [hex(v) for v in rb]
        p['rollback_nonzero_slots'] = [i for i, v in enumerate(rb) if v]
    else:
        errors.append('rollback_index array is truncated')

    for i in range(PERSISTENT_COUNT):
        off = 0x998 + i * PERSISTENT_SIZE
        entry = {'index': i, 'offset': off, 'size': PERSISTENT_SIZE}
        raw = field(off, PERSISTENT_SIZE)
        if raw is None:
            errors.append('persistent_value[%d] is truncated' % i)
            entry['truncated'] = True
            p['persistent_value'].append(entry)
            continue
        in_use, name_size, value_size = struct.unpack_from('<HHH', raw, 0)
        name_field = raw[6:6 + 56]
        value_field = raw[6 + 56:6 + 56 + 32]
        entry.update({
            'in_use': in_use,
            'name_size': name_size,
            'value_size': value_size,
            'name': cstr(name_field[:name_size]) if name_size <= 56 else cstr(name_field),
            'name_raw_hex': name_field.hex(),
            'value': value_field[:value_size].hex() if value_size <= 32 else None,
            'value_raw_hex': value_field.hex(),
        })
        if name_size > 56:
            errors.append('persistent_value[%d].name_size=%d > 56' % (i, name_size))
        if value_size > 32:
            errors.append('persistent_value[%d].value_size=%d > 32' % (i, value_size))
        if name_size and any(name_field[name_size:]):
            errors.append('persistent_value[%d] bytes after name_size are non-zero' % i)
        if value_size and any(value_field[value_size:]):
            errors.append('persistent_value[%d] bytes after value_size are non-zero' % i)
        p['persistent_value'].append(entry)

    frs_len = p['frs_sec_len']
    if frs_len is not None:
        frs_slot = field(0xCA8, FR_SEC_SIZE)
        if frs_len > FR_SEC_SIZE:
            errors.append('frs_sec_len=%d exceeds %d' % (frs_len, FR_SEC_SIZE))
        elif frs_slot is not None:
            p['frs_sec'] = frs_slot[:frs_len].hex()
            if frs_len and any(frs_slot[frs_len:]):
                errors.append('bytes after frs_sec_len are non-zero')
    else:
        errors.append('frs_sec_len is truncated')

    p['nonzero_ranges'] = nonzero_ranges(buf)
    p['ascii_strings'] = ascii_runs(buf, 4)
    p['layout'] = {
        'name': 'Qualcomm ABL DeviceInfo (AUTO_VIRT_ABL not set)',
        'device_info_size': STRUCT_SIZE,
        'legacy_poc_view': {
            'size': 0xCA8,
            'ipc_logging_enabled_at_0xca0': p['fdr_flag'],
            'padding_at_0xca1': p['padding_0xca1'],
        },
    }
    p['parse_ok'] = not errors
    return p


def print_human(p, show_hex=False, compare=None):
    print('KMTB / Qualcomm DeviceInfo parse')
    print('  file       :', p.get('_path', ''))
    print('  size       : %d (0x%x)' % (p['file_size'], p['file_size']))
    print('  sha256     : %s' % p['sha256'])
    print('  layout     : %s; sizeof(DeviceInfo)=0x%x' % (
        p['layout']['name'], p['layout']['device_info_size']))
    print('  magic      : %r' % p['magic'])
    print('  parse_ok   : %s' % p['parse_ok'])
    if p['errors']:
        print('  errors     :')
        for err in p['errors']:
            print('    -', err)
    print()
    print('Identity and flags')
    print('  [0x00d] is_unlocked                 : %s' % p['is_unlocked'])
    print('  [0x00e] is_unlock_critical          : %s' % p['is_unlock_critical'])
    print('  [0x00f] is_charger_screen_enabled   : %s' % p['is_charger_screen_enabled'])
    print('  [0x090] verity_mode                 : %s (%s)' % (p['verity_mode'], p['verity_mode_name']))
    print('  [0x091] reserved[3]                 : %s' % p['reserved_0x091'])
    print()
    print('Version strings')
    print('  [0x010] bootloader_version[64]     : %r%s' % (
        p['bootloader_version'], ' (all zero)' if p['bootloader_version_raw_hex'] == '00' * 64 else ''))
    print('  [0x050] radio_version[64]          : %r%s' % (
        p['radio_version'], ' (all zero)' if p['radio_version_raw_hex'] == '00' * 64 else ''))
    print()
    print('User public key')
    print('  [0x094] user_public_key_length     : %s' % p['user_public_key_length'])
    if p['user_public_key']:
        print('  [0x098] user_public_key            : %s' % p['user_public_key'])
    else:
        print('  [0x098] user_public_key            : (empty; 2048-byte slot, %d non-zero bytes)' %
              p['user_public_key_slot_nonzero'])
    if p['user_public_key_length'] is not None and p['user_public_key_length'] > 0:
        print('          slot SHA-256               : %s' % hashlib.sha256(
            bytes.fromhex(p['user_public_key_slot_hex'])[:p['user_public_key_length']]).hexdigest())
    print()
    print('Rollback index[32] at 0x898')
    if p['rollback_index'] is not None:
        for i in range(0, ROLLBACK_COUNT, 8):
            vals = p['rollback_index'][i:i + 8]
            print('  [%02d..%02d] ' % (i, i + 7) + ' '.join('%d(0x%x)' % (v, v) for v in vals))
        print('  nonzero slots: %s' % (p['rollback_nonzero_slots'] or 'none'))
    else:
        print('  (truncated)')
    print()
    print('Persistent value[8] at 0x998 (entry size 0x5e)')
    for e in p['persistent_value']:
        if e.get('truncated'):
            print('  [%d] @0x%x: (truncated)' % (e['index'], e['offset']))
            continue
        print('  [%d] @0x%x in_use=%d name_size=%d value_size=%d name=%r value=%s' % (
            e['index'], e['offset'], e['in_use'], e['name_size'], e['value_size'],
            e['name'], e['value'] if e['value'] is not None else '(invalid size)'))
        if int(e['name_raw_hex'], 16):
            print('       name_raw = %s' % e['name_raw_hex'])
        if int(e['value_raw_hex'], 16) and not e['value_size']:
            print('       value_raw = %s' % e['value_raw_hex'])
    print()
    print('Extended fields')
    print('  [0xc88] golden_snapshot             : %s (0x%x)' % (p['golden_snapshot'], p['golden_snapshot']))
    print('  [0xc90] AudioFramework[16]          : %r%s' % (
        p['audio_framework'], ' (all zero)' if p['audio_framework_raw_hex'] == '00' * 16 else ''))
    print('  [0xca0] FdrFlag                    : %s' % p['fdr_flag'])
    print('  [0xca1] padding[3]                 : %s' % p['padding_0xca1'])
    print('  [0xca4] FrsSecLen                  : %s' % p['frs_sec_len'])
    if p['frs_sec']:
        print('  [0xca8] FrsSec[32]                 : %s' % p['frs_sec'])
    else:
        print('  [0xca8] FrsSec[32]                 : (empty; slot all zero)')
    print('  tail [0x%x..0x%x]                : %d bytes, %d non-zero%s' % (
        p['tail_start'], max(p['tail_start'], p['file_size'] - 1),
        p['tail_length'], p['tail_nonzero'], ' (all zero)' if p['tail_nonzero'] == 0 else ''))
    print()
    print('Legacy POC 0xca8 view')
    print('  ipc_logging_enabled @0xca0         : %s' % p['layout']['legacy_poc_view']['ipc_logging_enabled_at_0xca0'])
    print('  padding @0xca1                     : %s' % p['layout']['legacy_poc_view']['padding_at_0xca1'])
    print()
    print('Non-zero byte ranges (offset ranges, inclusive):')
    print('  ' + ', '.join('0x%x..0x%x' % (a, b) for a, b in p['nonzero_ranges']))
    print('ASCII runs (length >= 4):')
    if p['ascii_strings']:
        for s in p['ascii_strings']:
            print('  @0x%x %r' % (s['offset'], s['text']))
    else:
        print('  none')
    if show_hex:
        print()
        print('Raw file (hex):')
        for i in range(0, p['file_size'], 16):
            raw = p.get('_raw')
            if raw is None:
                break
            print('%04x: %s' % (i, raw[i:i + 16].hex(' ')))
    if compare is not None:
        print()
        print('Compare with %s' % compare['path'])
        print('  size equal: %s, byte equal: %s, sha256 equal: %s' % (
            compare['size_equal'], compare['bytes_equal'], compare['sha256_equal']))
    print()
    if p['parse_ok']:
        print('RESULT: structurally valid KMTB DeviceInfo')
    else:
        print('RESULT: parsed with warnings/errors')
    if p['is_unlocked'] == 0:
        print('STATE: locked (is_unlocked=0)')
    else:
        print('STATE: is_unlocked=%d' % p['is_unlocked'])


def compare_files(a, b, b_path):
    return {
        'path': str(b_path),
        'size_equal': len(a) == len(b),
        'bytes_equal': a == b,
        'sha256_equal': hashlib.sha256(a).digest() == hashlib.sha256(b).digest(),
    }


def main(argv):
    args = list(argv)
    if '--help' in args or '-h' in args:
        print(__doc__)
        return 0
    as_json = '--json' in args
    show_hex = '--hex' in args
    compare_path = None
    if '--compare' in args:
        i = args.index('--compare')
        if i + 1 >= len(args):
            raise SystemExit('--compare needs a file')
        compare_path = args[i + 1]
        del args[i:i + 2]
    args = [a for a in args if a not in ('--json', '--hex')]
    path = Path(args[0]) if args else Path(DEFAULT_FILE)
    buf = path.read_bytes()
    p = parse(buf)
    p['_path'] = str(path)
    cmp = None
    if compare_path:
        other = Path(compare_path)
        cmp = compare_files(buf, other.read_bytes(), other)
        p['compare'] = cmp
    if as_json:
        # Do not serialize the raw buffer by default; --hex adds explicit hex.
        if show_hex:
            p['raw_hex'] = buf.hex()
        p.pop('_raw', None)
        print(json.dumps(p, indent=2, ensure_ascii=False))
    else:
        p['_raw'] = buf
        print_human(p, show_hex=show_hex, compare=cmp)
    return 0 if p['parse_ok'] else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
