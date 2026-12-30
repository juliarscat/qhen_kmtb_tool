#!/usr/bin/env python3
"""PS Portal 8.0.0 Q-HEN KMTB backup/unlock/restore flow.

The host connects with adb to a rooted Portal.  On every invocation it:

  1. checks root, build and the running KeyMint HAL;
  2. pushes the single device binary qhen_kmtb and starts it in `serve` mode
     through the normal QSEECom app bridge used by the existing ROP tooling;
  3. ensures a per-device AES-128-ECB helper keyblob exists: on first run it
     generates one with GENERATE_KEY, leaks its raw key with the heap
     over-read, probes the pair against the live TA, and dumps both under
     out/ (no blob or key from another device is reused);
  4. leaks the current boot's TA heap/image/libqsee bases automatically (no
     hard-coded ASLR addresses);
  5. temporarily redirects the TA's qsee_is_sw_fuse_blown GOT slot to a
     `mov w0,wzr; ret` gadget, so the built-in 0x202/0x203 handlers work;
  6. runs the requested read/write through the same server's K R / K W
     commands;
  7. restores the GOT and ROP handler fields.

Operations:
  status    read the current KMTB and decode it
  backup    read and save the current KMTB under backups/ on the host
  unlock    back up, apply Q-HEN's KMTB state changes, write and verify
  restore   write a saved backup back and verify it
  bootstrap generate + leak + probe + dump the per-device leak blob/key

Q-HEN's KMTB state change (crates/qhen_avb / qhen_unlock_init/devinfo.rs):
  is_unlocked       (0x0d)   = 1
  user_public_key_length (0x94) = 1032
  user_public_key   (0x98)   = AOSP testkey_rsa4096.avbpubkey (2048-byte slot)
  rollback_index[32](0x898)  = all zero
is_unlock_critical is left untouched (Q-HEN's provisioning helper does not set it).

This tool changes KMTB only.  Installing Q-HEN's Direct boot chain
(init_boot/recovery/vbmeta/vbmeta_2) and the corresponding data wipe remain
separate steps.
"""
import argparse
import contextlib
import datetime
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parent
LIB = ROOT / 'lib'
OUT = ROOT / 'out'
DEFAULT_BACKUPS = ROOT / 'backups'
DEFAULT_LOGS = ROOT / 'logs'
CACHE_DIR = ROOT / 'cache'
TESTKEY_PATH = ROOT / 'testkey_rsa4096.avbpubkey'
REMOTE_BIN = '/data/local/tmp/qhen_kmtb'
LEGACY_RAW_HELPER = '/data/local/tmp/kmtb_read'
EXPECTED_BUILD = '8.0.0-20261116.r1-relkey-dwc-rel'
EXPECTED_DEVICE = 'bengal_515'

# TA image-relative constants for the 8.0.0-20261116.r1-relkey-dwc-rel build.
# The per-boot image/libqsee/heap bases are discovered at runtime.
GOT_QSEE_IS_SW_FUSE_BLOWN = 0x47188
RET0_GADGET = 0x1C7C
TA_HANDLER_202 = 0x177D8
TA_HANDLER_203 = 0x17ADC
FUSE_ID = 1
# the old qsee_heaps leak layout used by kmportal
REG_TO_LIB_DELTA = 0x7ED08
B_TO_HEAP_DELTA = 0x15D20
IMAGE_TAG_DELTA = 0x43383

KMTB_STATE_BYTES = 0x1000
OFF_IS_UNLOCKED = 0x0D
OFF_IS_UNLOCK_CRITICAL = 0x0E
OFF_PUBKEY_LEN = 0x94
OFF_PUBKEY = 0x98
PUBKEY_SLOT = 2048
OFF_ROLLBACK = 0x898
ROLLBACK_SLOTS = 32
TESTKEY_LEN = 1032


def eprint(*a):
    print(*a, file=sys.stderr, flush=True)


def default_adb():
    """Find adb without embedding a user-specific SDK path."""
    if os.environ.get('ADB'):
        return os.environ['ADB']
    exe = shutil.which('adb') or shutil.which('adb.exe')
    if exe:
        return exe
    local = os.environ.get('LOCALAPPDATA')
    if local:
        p = pathlib.Path(local) / 'Android' / 'Sdk' / 'platform-tools' / 'adb.exe'
        if p.is_file():
            return str(p)
    return 'adb'


def portable_ref(p):
    """Path stored in JSON metadata: tool-relative when possible, never an absolute path."""
    try:
        return pathlib.Path(p).resolve().relative_to(ROOT.resolve()).as_posix()
    except Exception:
        return pathlib.Path(p).name


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def now_stamp():
    return datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')


def brief_state(p):
    return {
        'is_unlocked': p['is_unlocked'],
        'is_unlock_critical': p['is_unlock_critical'],
        'bootloader_version': p['bootloader_version'],
        'radio_version': p['radio_version'],
        'verity_mode': p['verity_mode'],
        'user_public_key_length': p['user_public_key_length'],
        'user_public_key_sha256': (hashlib.sha256(bytes.fromhex(p['user_public_key'])).hexdigest()
                                   if p.get('user_public_key') else None),
        'rollback_nonzero_slots': p.get('rollback_nonzero_slots'),
        'sha256': p['sha256'],
    }


def decode_report(data, path_label='<memory>'):
    import parse_kmtb as pkmt
    p = pkmt.parse(data)
    p['_path'] = path_label
    return p


def print_state(p, title='KMTB'):
    b = brief_state(p)
    print('%s: size=%d sha256=%s' % (title, p['file_size'], b['sha256']))
    print('  is_unlocked=%d is_unlock_critical=%d verity_mode=%d(%s)' % (
        b['is_unlocked'], b['is_unlock_critical'], b['verity_mode'], p['verity_mode_name']))
    print('  user_public_key_length=%d%s' % (
        b['user_public_key_length'],
        ('  pubkey_sha256=' + b['user_public_key_sha256']) if b['user_public_key_sha256'] else ''))
    print('  bootloader_version=%r radio_version=%r' % (
        b['bootloader_version'], b['radio_version']))
    print('  rollback_nonzero_slots=%s' % (b['rollback_nonzero_slots'] or 'none'))
    print('  persistent_values_nonempty=%d' % sum(1 for e in p['persistent_value'] if e.get('in_use')))
    if p['errors']:
        print('  parser warnings: %s' % p['errors'])


class Adb(object):
    def __init__(self, adb_path, serial, timeout):
        self.adb = adb_path
        self.serial = serial
        self.timeout = timeout

    def run(self, args, timeout=None):
        p = subprocess.run([self.adb, '-s', self.serial] + list(args),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout if timeout is not None else self.timeout)
        return p.returncode, p.stdout.decode('utf-8', 'replace')

    def shell(self, cmd, timeout=None):
        return self.run(['shell', cmd], timeout=timeout)

    def check_output(self, cmd, timeout=None):
        rc, out = self.shell(cmd, timeout=timeout)
        if rc != 0:
            raise RuntimeError('adb shell %r failed rc=%d: %s' % (cmd, rc, out.strip()))
        return out.strip()


def check_device(adb, skip_build_check=False):
    rc, out = adb.run(['get-state'])
    if rc != 0 or out.strip() != 'device':
        raise RuntimeError('Portal adb device not ready: %s' % out.strip())
    build = adb.check_output('getprop ro.build.display.id')
    device = adb.check_output('getprop ro.product.vendor.device')
    adb.build_id = build
    if not skip_build_check and build != EXPECTED_BUILD:
        raise RuntimeError('unexpected build %r (expected %r); refusing because TA offsets are build-specific'
                           % (build, EXPECTED_BUILD))
    if not skip_build_check and device != EXPECTED_DEVICE:
        raise RuntimeError('unexpected vendor device %r (expected %r)' % (device, EXPECTED_DEVICE))
    rc, root_out = adb.shell('/data/local/tmp/su 0 -c id')
    if rc != 0 or 'uid=0' not in root_out:
        raise RuntimeError('no root: /data/local/tmp/su 0 -c id -> %r; after a reboot restore DirtyFrag/dfroot root first'
                           % root_out.strip())
    rc, sel = adb.shell('getenforce')
    print('[device] build=%s device=%s root=yes selinux=%s' % (
        build, device, sel.strip()))
    rc, pid = adb.shell('pidof android.hardware.security.keymint-service-qti')
    pid = pid.strip()
    if rc != 0 or not pid:
        raise RuntimeError('KeyMint HAL is not running; KMTB 0x202/0x203 needs the booted HAL RPMB listener')
    adb.boot_id = adb.check_output('cat /proc/sys/kernel/random/boot_id')
    print('[device] KeyMint HAL pid=%s' % pid)
    print('[device] boot_id=%s' % adb.boot_id)


def deploy_binary(adb, binary):
    if not binary.is_file():
        raise RuntimeError('missing device binary %s' % binary)
    rc, out = adb.run(['push', str(binary), REMOTE_BIN])
    if rc != 0:
        raise RuntimeError('adb push helper failed: %s' % out.strip())
    rc, out = adb.shell('chmod 755 %s' % REMOTE_BIN)
    if rc != 0:
        raise RuntimeError('chmod helper failed: %s' % out.strip())
    print('[device] helper deployed: %s (%d bytes)' % (REMOTE_BIN, binary.stat().st_size))


def cleanup_remote_helpers(adb):
    """Remove this run's device-side helper and the legacy raw KMTB reader."""
    paths = [REMOTE_BIN, LEGACY_RAW_HELPER]
    rc, out = adb.shell('rm -f %s' % ' '.join(paths))
    if rc != 0:
        eprint('[cleanup] warning: failed to remove remote helpers: %s' % out.strip())
    else:
        print('[cleanup] removed %s' % ', '.join(paths))


def load_modules():
    # Called after env/ADB/serial are fixed.  kmportal resolves its OUT
    # relative to its own file, so the copied module uses tool/out.
    if str(LIB) not in sys.path:
        sys.path.insert(0, str(LIB))
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import kmraw
    import kmportal as kp
    import kmbootstrap as kb
    import kmropctx as rc
    import kmrop as kr
    import parse_kmtb as pkmt
    return {'kmraw': kmraw, 'kp': kp, 'kb': kb, 'rc': rc, 'kr': kr, 'pkmt': pkmt}


def discover_addresses(km, logdir, boot_log=True):
    """Discover this boot's TA image/libqsee/heap bases across heap layouts."""
    kp, kb = km['kp'], km['kb']
    logdir.mkdir(parents=True, exist_ok=True)
    logpath = logdir / ('discover_%s.log' % now_stamp())
    print('[discover] leaking TA addresses for the current boot (log: %s)' % logpath)
    sess = None
    out = None
    try:
        with open(logpath, 'w', encoding='utf-8') as logf, contextlib.redirect_stdout(logf):
            blob = kp.require_blob()
            leak_key = kp.require_key()
            info = None
            used_layout = None
            used_delta = None
            for name, nfill, extras, delta in kb.DISCOVERY_LAYOUTS:
                print('=== discovery layout %s ===' % name)
                try:
                    res = kb.run_overread_layout(blob, nfill, extras,
                                                 count=0x2000, log=print)
                except Exception as e:
                    print('layout %s failed: %s' % (name, e))
                    continue
                i = res['info']
                print('layout %s: B=%r REG=%r' % (name, i.get('B'), i.get('REG')))
                if i.get('B') is not None and i.get('REG') is not None:
                    info = i
                    used_layout = name
                    used_delta = delta
                    break
            if info is None:
                raise RuntimeError('no discovery layout exposed B/REG; see %s' % logpath)
            B, REG = info['B'], info['REG']
            lib = REG - REG_TO_LIB_DELTA
            if lib & 0xFFF:
                raise RuntimeError('non-page-aligned libqsee base %#x (REG=%#x)' % (lib, REG))
            # run_overread_layout only needed the blob; restore the runtime key
            # before the reader phase decrypts arbitrary memory locally.
            kp.configure(blob, leak_key)
            if used_delta is None:
                raise RuntimeError('internal error: discovery layout has no heap delta')
            heap = B - used_delta
            if heap & 0xFFF:
                raise RuntimeError('non-page-aligned heap base %#x (B=%#x layout=%s)'
                                   % (heap, B, used_layout))
            sess = kp.Session(rsplen=0x200)
            results = kp.run_reader(sess, [heap + 0xC0, heap + 0xC8])
            image = struct.unpack_from('<Q', results[0][1], 0)[0]
            mirror = struct.unpack_from('<Q', results[1][1], 0)[0]
            if image == 0 or (image & 0xFFF):
                raise RuntimeError('unexpected TA image base %#x' % image)
            if mirror != image + IMAGE_TAG_DELTA:
                raise RuntimeError('heap header sanity check failed: image=%#x mirror=%#x' % (image, mirror))
            out = {'image': image, 'lib': lib, 'heap': heap, 'B': B, 'REG': REG}
            print('discover: layout=%s B=%#x REG=%#x image=%#x lib=%#x heap=%#x'
                  % (used_layout, B, REG, image, lib, heap))
    finally:
        if sess is not None:
            try:
                sess.cleanup()
                sess.close()
            except Exception:
                pass
    print('[discover] image=%#x libqsee=%#x heap=%#x' % (out['image'], out['lib'], out['heap']))
    return out, logpath


def get_addresses(km, adb, logdir, refresh=False):
    cache_path = CACHE_DIR / 'boot_addresses.json'
    if not refresh and cache_path.is_file():
        try:
            cache = json.loads(cache_path.read_text(encoding='utf-8'))
            a = cache.get('addresses', {})
            if (cache.get('boot_id') == adb.boot_id and
                    cache.get('build') == adb.build_id and
                    all(isinstance(a.get(k), int) and a[k] > 0
                        for k in ('image', 'lib', 'heap', 'B', 'REG'))):
                print('[discover] using cached addresses for boot_id=%s' % adb.boot_id)
                return a, logdir / pathlib.Path(cache.get('log', '')).name
        except Exception:
            pass
    addrs, logpath = discover_addresses(km, logdir)
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache = {
        'boot_id': adb.boot_id,
        'build': adb.build_id,
        'discovered_at': datetime.datetime.now().astimezone().isoformat(),
        'log': portable_ref(logpath),
        'addresses': addrs,
    }
    tmp = cache_path.with_suffix('.json.tmp')
    tmp.write_text(json.dumps(cache, indent=2), encoding='utf-8')
    tmp.replace(cache_path)
    print('[discover] cached for boot_id=%s -> %s' % (adb.boot_id, cache_path))
    return addrs, logpath


class KmtbRop(object):
    """One ROP session with the SW-fuse GOT temporarily bypassed."""
    def __init__(self, km, addrs, logdir):
        self.km = km
        self.addrs = addrs
        self.image = addrs['image']
        self.lib = addrs['lib']
        self.logdir = logdir
        self.logpath = logdir / ('rop_%s.log' % now_stamp())
        self.logf = None
        self.c = None
        self.fuse_got_addr = self.image + GOT_QSEE_IS_SW_FUSE_BLOWN
        self.fuse_orig = None
        self.fuse_patched = False
        self.cleanup_error = None

    def __enter__(self):
        rc = self.km['rc']
        kr = self.km['kr']
        self.logdir.mkdir(parents=True, exist_ok=True)
        self.logf = open(self.logpath, 'w', encoding='utf-8')
        try:
            with contextlib.redirect_stdout(self.logf):
                self.c = rc.RopContext(self.image, self.lib)
                self.c.open()
                # Refuse to patch a different TA layout even if a user forced
                # --skip-build-check.  Only two small ROP reads are needed.
                gadget = self.c.read(self.image + RET0_GADGET, 8)
                if gadget != bytes.fromhex('e0031f2ac0035fd6'):
                    raise RuntimeError('ret0 gadget bytes mismatch at %#x: %s'
                                       % (self.image + RET0_GADGET, gadget.hex()))
                table = self.c.read(self.image + 0x456B0, 0x20)
                cmd202, _, _, fn202 = struct.unpack_from('<IHHQ', table, 0)
                cmd203, _, _, fn203 = struct.unpack_from('<IHHQ', table, 16)
                if (cmd202 != 0x0202 or fn202 != self.image + TA_HANDLER_202 or
                        cmd203 != 0x0203 or fn203 != self.image + TA_HANDLER_203):
                    raise RuntimeError('TA command table handler layout mismatch: '
                                       '202=%#x/%#x 203=%#x/%#x'
                                       % (cmd202, fn202, cmd203, fn203))
                orig = struct.unpack('<Q', self.c.read(self.fuse_got_addr, 8))[0]
                if not (self.lib < orig < self.lib + 0x100000):
                    raise RuntimeError('unexpected qsee_is_sw_fuse_blown GOT value %#x' % orig)
                self.fuse_orig = orig
                kr.write_mem(self.c.sess, self.fuse_got_addr,
                             struct.pack('<Q', self.image + RET0_GADGET))
                chk = struct.unpack('<Q', self.c.read(self.fuse_got_addr, 8))[0]
                if chk != self.image + RET0_GADGET:
                    raise RuntimeError('fuse GOT patch verify failed: got %#x wanted %#x'
                                       % (chk, self.image + RET0_GADGET))
                self.fuse_patched = True
                print('fuse GOT %#x: %#x -> %#x' % (
                    self.fuse_got_addr, orig, self.image + RET0_GADGET))
        except Exception:
            self._cleanup()
            raise
        print('[rop] boot addresses active, SW-fuse gate bypassed (%s)' % self.logpath)
        return self

    def read_kmtb(self):
        d = self.c.sess.ch.kmtb_read()
        if d['outer'] != 0 or d['inner'] != 0 or d['length'] != KMTB_STATE_BYTES:
            raise RuntimeError('READ_DEVICE_STATE failed: outer=%d inner=%d len=%d'
                               % (d['outer'], d['inner'], d['length']))
        if len(d['data']) != KMTB_STATE_BYTES:
            raise RuntimeError('READ_DEVICE_STATE returned %d bytes' % len(d['data']))
        if d['data'][:13] != b'ANDROID-BOOT!':
            raise RuntimeError('READ_DEVICE_STATE buffer has no ANDROID-BOOT! magic')
        return d['data']

    def write_kmtb(self, data):
        if len(data) != KMTB_STATE_BYTES:
            raise ValueError('KMTB must be 4096 bytes')
        r = self.c.sess.ch.kmtb_write(data)
        return r

    def _cleanup(self):
        if self.c is None:
            if self.logf:
                self.logf.close()
                self.logf = None
            return
        kr = self.km['kr']
        errors = []
        try:
            with contextlib.redirect_stdout(self.logf):
                if self.fuse_patched:
                    try:
                        kr.write_mem(self.c.sess, self.fuse_got_addr,
                                     struct.pack('<Q', self.fuse_orig))
                        chk = struct.unpack('<Q', self.c.read(self.fuse_got_addr, 8))[0]
                        if chk != self.fuse_orig:
                            errors.append('fuse GOT restore mismatch %#x != %#x' % (chk, self.fuse_orig))
                        else:
                            print('fuse GOT restored %#x' % chk)
                            self.fuse_patched = False
                    except Exception as e:
                        errors.append('fuse GOT restore failed: %r' % (e,))
                try:
                    self.c.close()
                except Exception as e:
                    errors.append('RopContext.close: %r' % (e,))
        finally:
            if self.logf:
                self.logf.close()
                self.logf = None
            self.c = None
        if errors:
            self.cleanup_error = '; '.join(errors)
            eprint('[rop] WARNING cleanup: ' + self.cleanup_error)
            eprint('[rop] see log: ' + str(self.logpath))

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._cleanup()
        return False


def save_snapshot(backup_dir, data, kind, meta, update_latest=False, durable=False):
    backup_dir.mkdir(parents=True, exist_ok=True)
    p = decode_report(data)
    if p['errors']:
        raise RuntimeError('refusing to save invalid KMTB: %s' % p['errors'])
    stamp = now_stamp()
    name = '%s_%s_%s.bin' % (kind, stamp, p['sha256'][:8])
    path = backup_dir / name
    with open(path, 'wb') as f:
        f.write(data)
        f.flush()
        if durable:
            os.fsync(f.fileno())
    meta = dict(meta)
    meta.update({
        'kind': kind,
        'file': portable_ref(path),
        'size': len(data),
        'sha256': p['sha256'],
        'saved_at': datetime.datetime.now().astimezone().isoformat(),
        'state': brief_state(p),
    })
    jpath = path.with_suffix('.json')
    jpath.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding='utf-8')
    if update_latest:
        latest = {'file': portable_ref(path), 'sha256': p['sha256'], 'kind': kind,
                  'saved_at': meta['saved_at'], 'state': brief_state(p)}
        tmp = backup_dir / 'latest.json.tmp'
        tmp.write_text(json.dumps(latest, indent=2, ensure_ascii=False), encoding='utf-8')
        tmp.replace(backup_dir / 'latest.json')
    print('[backup] %s -> %s (%d bytes, sha256=%s)' % (kind, path, len(data), p['sha256']))
    return path, meta


def latest_backup_path(backup_dir):
    p = backup_dir / 'latest.json'
    if p.is_file():
        meta = json.loads(p.read_text(encoding='utf-8'))
        f = pathlib.Path(meta['file'])
        if not f.is_absolute():
            f = ROOT / f
            if not f.is_file():
                f = backup_dir / pathlib.Path(meta['file']).name
        if f.is_file():
            return f
    candidates = sorted(backup_dir.glob('kmtb_backup_*.bin'), key=lambda x: x.stat().st_mtime)
    if candidates:
        return candidates[-1]
    raise RuntimeError('no saved backup found; run the `backup` command or pass --from FILE')


def load_testkey():
    k = TESTKEY_PATH.read_bytes()
    if len(k) != TESTKEY_LEN:
        raise RuntimeError('unexpected testkey length %d (expected %d)' % (len(k), TESTKEY_LEN))
    if k[:4] != b'\x00\x00\x10\x00':
        raise RuntimeError('testkey does not look like an AVB RSA-4096 public key')
    return k


def make_qhen_unlocked(backup, testkey):
    if len(backup) != KMTB_STATE_BYTES or backup[:13] != b'ANDROID-BOOT!':
        raise RuntimeError('invalid KMTB backup')
    new = bytearray(backup)
    old_unlocked = new[OFF_IS_UNLOCKED]
    old_pklen = struct.unpack_from('<I', new, OFF_PUBKEY_LEN)[0]
    new[OFF_IS_UNLOCKED] = 1
    struct.pack_into('<I', new, OFF_PUBKEY_LEN, len(testkey))
    new[OFF_PUBKEY:OFF_PUBKEY + PUBKEY_SLOT] = b'\x00' * PUBKEY_SLOT
    new[OFF_PUBKEY:OFF_PUBKEY + len(testkey)] = testkey
    new[OFF_ROLLBACK:OFF_ROLLBACK + ROLLBACK_SLOTS * 8] = b'\x00' * (ROLLBACK_SLOTS * 8)
    p = decode_report(bytes(new))
    if p['errors']:
        raise RuntimeError('constructed unlock KMTB failed validation: %s' % p['errors'])
    if p['is_unlocked'] != 1 or p['user_public_key_length'] != len(testkey) or any(p['rollback_index']):
        raise RuntimeError('constructed unlock KMTB verification failed')
    return bytes(new), {'old_is_unlocked': old_unlocked, 'old_user_public_key_length': old_pklen}


def command_backup(km, adb, args, addrs, logdir):
    with KmtbRop(km, addrs, logdir) as dev:
        current = dev.read_kmtb()
    p = decode_report(current)
    path, meta = save_snapshot(
        args.backup_dir, current, 'kmtb_backup',
        {'command': 'backup', 'addresses': addrs, 'build': adb.build_id},
        update_latest=True, durable=True)
    print_state(p, 'current KMTB')
    if dev.cleanup_error:
        eprint('[backup] WARNING: ROP cleanup error: %s' % dev.cleanup_error)
        return 2
    return 0


def command_status(km, adb, args, addrs, logdir):
    with KmtbRop(km, addrs, logdir) as dev:
        current = dev.read_kmtb()
    p = decode_report(current)
    print_state(p, 'current KMTB')
    print('[status] backups: %s' % args.backup_dir)
    if dev.cleanup_error:
        eprint('[status] WARNING: ROP cleanup error: %s' % dev.cleanup_error)
        return 2
    return 0


def command_unlock(km, adb, args, addrs, logdir):
    testkey = load_testkey()
    with KmtbRop(km, addrs, logdir) as dev:
        current = dev.read_kmtb()
        p0 = decode_report(current)
        print_state(p0, 'before unlock')
        new, info = make_qhen_unlocked(current, testkey)
        p1 = decode_report(new)
        if current == new:
            print('[unlock] current KMTB already matches Q-HEN Direct unlock state; no write performed')
            print_state(p1, 'current unlock state')
        else:
            backup_path, _ = save_snapshot(
                args.backup_dir, current, 'kmtb_pre_unlock',
                {'command': 'unlock', 'phase': 'pre-write', 'addresses': addrs, 'build': adb.build_id},
                update_latest=True, durable=True)
            target_path, _ = save_snapshot(
                args.backup_dir, new, 'kmtb_unlock_target',
                {'command': 'unlock', 'phase': 'target', 'addresses': addrs, 'build': adb.build_id,
                 'testkey_sha256': sha256(testkey)},
                update_latest=False, durable=True)
            print_state(p1, 'target after Q-HEN modification')
            print('[unlock] backup=%s' % backup_path)
            print('[unlock] target=%s' % target_path)
            print('[unlock] changes: old_is_unlocked=%d -> 1, old_user_public_key_length=%d -> %d, rollback[0..31] -> 0' % (
                info['old_is_unlocked'], info['old_user_public_key_length'], len(testkey)))
            if args.dry_run:
                print('[unlock] --dry-run: no KMTB write performed')
            else:
                res = dev.write_kmtb(new)
                print('[unlock] 0x203: write outer=%d inner=%d; readback outer=%d inner=%d' % (
                    res['write_outer'], res['write_inner'], res['read_outer'], res['read_inner']))
                if (res['write_outer'] != 0 or res['write_inner'] != 0 or
                        res['read_outer'] != 0 or res['read_inner'] != 0 or
                        res['length'] != KMTB_STATE_BYTES or res['readback'] != new):
                    print('[unlock] verification FAILED; attempting rollback write of the pre-unlock backup')
                    try:
                        rb = dev.write_kmtb(current)
                        print('[unlock] rollback write statuses: write=%d/%d read=%d/%d equal=%s' % (
                            rb['write_outer'], rb['write_inner'], rb['read_outer'], rb['read_inner'],
                            rb['readback'] == current))
                    except Exception as e:
                        eprint('[unlock] rollback write failed: %r' % (e,))
                    raise RuntimeError('WRITE_KM_DEVICE_STATE verification failed')
                after = res['readback']
                after_path, _ = save_snapshot(
                    args.backup_dir, after, 'kmtb_after_unlock',
                    {'command': 'unlock', 'phase': 'post-write', 'addresses': addrs, 'build': adb.build_id,
                     'source_backup': portable_ref(backup_path)},
                    update_latest=False, durable=True)
                p2 = decode_report(after)
                print_state(p2, 'verified after unlock')
                print('[unlock] RPMB write verified; unlocked snapshot=%s' % after_path)
                print('[unlock] Q-HEN init_boot/recovery/vbmeta install (Direct) is still required')
    if dev.cleanup_error:
        eprint('[unlock] WARNING: ROP cleanup error after successful KMTB write: %s' % dev.cleanup_error)
        return 2
    return 0


def command_restore(km, adb, args, addrs, logdir):
    src = pathlib.Path(args.from_file) if args.from_file else latest_backup_path(args.backup_dir)
    if not src.is_absolute():
        src = (pathlib.Path.cwd() / src)
    if not src.is_file():
        raise RuntimeError('backup file not found: %s' % src)
    target = src.read_bytes()
    pt = decode_report(target)
    if pt['errors']:
        raise RuntimeError('backup file is not a valid KMTB: %s' % pt['errors'])
    print('[restore] source=%s sha256=%s' % (src, pt['sha256']))
    print_state(pt, 'restore target')
    if pt['is_unlocked'] == 0:
        print('[restore] note: target is a locked state; only use it when the installed boot chain is also the locked/OEM chain')
    with KmtbRop(km, addrs, logdir) as dev:
        current = dev.read_kmtb()
        pcur = decode_report(current)
        print_state(pcur, 'before restore')
        pre_path, _ = save_snapshot(
            args.backup_dir, current, 'kmtb_pre_restore',
            {'command': 'restore', 'phase': 'pre-write', 'addresses': addrs,
              'build': adb.build_id, 'restore_source': portable_ref(src)},
            update_latest=False, durable=True)
        res = dev.write_kmtb(target)
        print('[restore] 0x203: write outer=%d inner=%d; readback outer=%d inner=%d' % (
            res['write_outer'], res['write_inner'], res['read_outer'], res['read_inner']))
        if (res['write_outer'] != 0 or res['write_inner'] != 0 or
                res['read_outer'] != 0 or res['read_inner'] != 0 or
                res['length'] != KMTB_STATE_BYTES or res['readback'] != target):
            print('[restore] verification FAILED; attempting rollback write of the pre-restore state')
            try:
                rb = dev.write_kmtb(current)
                print('[restore] rollback write statuses: write=%d/%d read=%d/%d equal=%s' % (
                    rb['write_outer'], rb['write_inner'], rb['read_outer'], rb['read_inner'],
                    rb['readback'] == current))
            except Exception as e:
                eprint('[restore] rollback write failed: %r' % (e,))
            raise RuntimeError('restore verification failed; pre-restore snapshot: %s' % pre_path)
        after_path, _ = save_snapshot(
            args.backup_dir, res['readback'], 'kmtb_after_restore',
            {'command': 'restore', 'phase': 'post-write', 'addresses': addrs,
              'build': adb.build_id, 'restore_source': portable_ref(src)},
            update_latest=False, durable=True)
        p2 = decode_report(res['readback'])
        print_state(p2, 'verified after restore')
        print('[restore] RPMB write verified; post-restore snapshot=%s' % after_path)
    if dev.cleanup_error:
        eprint('[restore] WARNING: ROP cleanup error after successful KMTB write: %s' % dev.cleanup_error)
        return 2
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='PS Portal 8.0.0 Q-HEN KMTB backup / unlock / restore tool')
    parser.add_argument('command', choices=['status', 'backup', 'unlock', 'restore', 'bootstrap'])
    parser.add_argument('--serial', default=None,
                        help='adb serial (also read from the SERIAL environment variable)')
    parser.add_argument('--adb', default=None,
                        help='adb executable (fallback: ADB env var, PATH, or Android SDK)')
    parser.add_argument('--backup-dir', default=str(DEFAULT_BACKUPS))
    parser.add_argument('--log-dir', default=str(DEFAULT_LOGS))
    parser.add_argument('--from', dest='from_file', default=None,
                        help='restore source file (default: backups/latest.json)')
    parser.add_argument('--dry-run', action='store_true',
                        help='unlock: prepare and save target but do not write KMTB')
    parser.add_argument('--skip-build-check', action='store_true',
                        help='allow a different build id (still validates the TA handler layout later)')
    parser.add_argument('--refresh-addresses', action='store_true',
                        help='ignore the per-boot address cache and run the TA leak again')
    parser.add_argument('--refresh-bootstrap', action='store_true',
                        help='generate a fresh per-device leak blob/key pair instead of reusing out/')
    parser.add_argument('--i-understand-risk', action='store_true',
                        help='required for unlock (real write) and restore; read README first')
    args = parser.parse_args(argv)
    if not args.serial:
        args.serial = os.environ.get('SERIAL')
    if not args.serial:
        parser.error('no adb serial configured; pass --serial <HOST>:<PORT> or set SERIAL')
    if not args.adb:
        args.adb = default_adb()

    args.backup_dir = pathlib.Path(args.backup_dir)
    logdir = pathlib.Path(args.log_dir)
    args.backup_dir.mkdir(parents=True, exist_ok=True)
    logdir.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)

    write_intent = (args.command == 'unlock' and not args.dry_run) or args.command == 'restore'
    if write_intent and not args.i_understand_risk:
        eprint('WARNING: this command writes RPMB KMTB (boot/unlock state).')
        eprint('This is a PoC for one PS Portal 8.0.0 build only.  A wrong write, wrong')
        eprint('firmware, interrupted write or tool error can brick the device; recovery may')
        eprint('require opening the unit and desoldering eMMC / external eMMC recovery.')
        eprint('Read README.md.  If you understand the risk, re-run with --i-understand-risk.')
        return 2

    if not (ROOT / 'qhen_kmtb').is_file():
        raise SystemExit('missing device binary: %s' % (ROOT / 'qhen_kmtb'))

    adb = Adb(args.adb, args.serial, 120)
    cleanup_needed = False
    try:
        check_device(adb, skip_build_check=args.skip_build_check)
        cleanup_needed = True
        deploy_binary(adb, ROOT / 'qhen_kmtb')

        # kmraw reads these at import time; kmportal's OUT is tool/out.
        os.environ['ADB'] = args.adb
        os.environ['SERIAL'] = args.serial
        os.environ['QHEN_KMTB_BIN'] = REMOTE_BIN
        km = load_modules()

        force_asset = args.command == 'bootstrap' or args.refresh_bootstrap
        blob, key, meta = km['kb'].ensure_leak_asset(
            OUT, build_id=adb.build_id, device=EXPECTED_DEVICE,
            refresh=force_asset, log=print)
        if args.command == 'bootstrap':
            print('[bootstrap] blob=%s (%d bytes, sha256=%s)' % (
                OUT / km['kb'].BLOB_NAME, len(blob), meta['blob_sha256']))
            print('[bootstrap] key=%s' % key.hex())
            print('[bootstrap] key metadata=%s' % (OUT / km['kb'].KEY_NAME))
            print('[done] command=bootstrap')
            return 0

        addrs, dlog = get_addresses(km, adb, logdir, refresh=args.refresh_addresses)
        handlers = {
            'status': command_status,
            'backup': command_backup,
            'unlock': command_unlock,
            'restore': command_restore,
        }
        rc = handlers[args.command](km, adb, args, addrs, logdir)
        print('[done] command=%s' % args.command)
        return rc
    finally:
        if cleanup_needed:
            cleanup_remote_helpers(adb)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        eprint('ERROR:', exc)
        sys.exit(1)
