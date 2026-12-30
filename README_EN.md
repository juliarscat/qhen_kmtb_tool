# PS Portal 8.0.0 Q-HEN KMTB Tool

# ⚠️⚠️⚠️ HIGH-RISK WARNING — READ BEFORE USE ⚠️⚠️⚠️

> ## **Do not run the write operations of `unlock` or `restore` unless you fully understand what you are doing and can open the device, desolder the eMMC, and recover it with an external programmer.**
>
> ## **This is only a PoC, verified only on the author's PS Portal 8.0.0 (`bengal_515`, `8.0.0-20261116.r1-relkey-dwc-rel`).**
>
> - `unlock` and `restore` write the KMTB in RPMB through the Keymaster TA. This changes the bootloader unlock state, AVB user key and rollback index.
> - The wrong firmware/build, wrong TA addresses, a ROP/GOT fault, an interrupted write or a power loss can make the device fail to boot.
> - This device has no public EDL firehose, bootloader fastboot, or software-only brick recovery path. Serious bricks generally require opening the unit, desoldering the eMMC, or using an external eMMC reader/programmer.
> - Do not write without a local KMTB backup that you have verified is readable. Do not use this tool on other firmware or another device.
> - Write commands are refused by default. They only run when `--i-understand-risk` is explicitly supplied.
>
> **POC ONLY. USE AT YOUR OWN RISK. IF YOU BRICK IT, YOU MAY HAVE TO OPEN THE DEVICE AND DESOLDER THE eMMC TO RECOVER IT.**

## Intended Use and Disclaimer

This project is a strict security research proof of concept (PoC) for the specific PS Portal 8.0.0 build named above.

- Use it only on devices you own or are explicitly authorized to test.
- It is not a general-purpose unlocking service or a supported product, and comes with no guarantee of fitness, safety, or brick recovery.
- Write operations can brick the device, cause data loss, void warranties, or violate local laws, platform rules, or terms of service; you are solely responsible for your use.
- The authors accept no liability for device damage, data loss, or legal consequences.
- This repository contains no device-bound keyblob, plaintext key, device-state backup, or user data. Files generated under `out/` at runtime are valid only for the device that generated them.
- This project is not affiliated with or endorsed by Sony, Qualcomm, or Google. If you publish vulnerability research based on this work, follow applicable legal and disclosure requirements.

## Overview

A backup, Q-HEN unlock-state writer, and restore tool for the PS Portal 8.0.0 KMTB: the `ANDROID-BOOT!` DeviceInfo structure stored in RPMB. Target build: `8.0.0-20261116.r1-relkey-dwc-rel` (`bengal_515`).

The tool directory is self-contained: TA heap leaking, address discovery, ROP construction, KMTB parsing, and device-side read/write are all loaded from this directory. It does not depend on the old external `scripts` directory.

After every command, the cleanup stage removes `/data/local/tmp/qhen_kmtb` and `/data/local/tmp/kmtb_read` from the device; the next invocation redeploys `qhen_kmtb` automatically. `/data/local/tmp/kmtb_read` is only a legacy cleanup target: this tool neither invokes nor depends on it. `kmraw`'s `kmtb_read()` is a Python method name that sends the `qhen_kmtb` `K R` command.

## Files

- `qhen_kmtb.py`: the only host-side entry point (backup / unlock / restore / status / initial bootstrap).
- `qhen_kmtb`: the only device-side aarch64 binary. The same process provides:
  - the raw QSEECom ROP channel (`serve`);
  - `K R`: reads the 4096-byte KMTB from the Keymaster TA via `READ_KM_DEVICE_STATE (0x202)`;
  - `K W`: writes the KMTB via `WRITE_KM_DEVICE_STATE (0x203)` and automatically reads it back.
- `qhen_kmtb.c`: source for the device-side binary.
- `parse_kmtb.py`: complete KMTB parser, also kept separately in the tool directory.
- `testkey_rsa4096.avbpubkey`: the AOSP RSA-4096 AVB public key used by Q-HEN (1032 bytes).
- `lib/`: bundled ROP / TA leak support modules (`kmportal.py`, `kmbootstrap.py`, `kmraw.py`, `kmrop.py`, `kmropctx.py`, etc.). `lib/kmbootstrap.py` generates, leaks, verifies and caches the device-bound keyblob.
- `out/ecb_bothpad_blob.bin`: the 194-byte AES-128-ECB keyblob used by the heap leak and read primitives. Generated automatically on first run; device-bound.
- `out/ecb_bothpad_key.json`: plaintext-key dump for that blob (`key_hex`, `key_sha256`, `blob_sha256`, and other metadata). Also generated automatically on first run.
- `backups/`, `logs/`, `cache/`: runtime-only host snapshots, logs and per-`boot_id` address cache. They may be absent initially.

## Dependencies

- Host Python modules use only the Python standard library, modules inside `lib/`, and the third-party `cryptography` package. Nothing is imported from the old external `scripts` directory.
- Only two kinds of device-bound data exist at runtime: the AES keyblob/plaintext-key files under `out/` (protected by `blob_sha256`/`key_sha256` and a live ENCRYPT/DECRYPT probe) and `cache/boot_addresses.json` (keyed by `boot_id` and build). They are not static inputs shipped with the tool. If they are missing, corrupt, belong to a different boot, or were copied from another device, the tool re-leaks or regenerates them automatically, so the tool remains usable across devices.

## Prerequisites

1. Device build: `8.0.0-20261116.r1-relkey-dwc-rel`, `ro.product.vendor.device=bengal_515`.
2. The device is booted and temporary root is available (DirtyFrag / `/data/local/tmp/dfroot` on the device), with `/data/local/tmp/su 0 -c id` returning `uid=0`.
3. `android.hardware.security.keymint-service-qti` is running (the KeyMint HAL owns the KMTB RPMB listener 0x2000).
4. Host Python has the `cryptography` package installed.
5. Host `adb` is available and the device serial is supplied by environment variable or command-line option.

The tool does not perform privilege escalation and does not install Q-HEN's `init_boot` / `recovery` / `vbmeta` / `vbmeta_system`. It only changes KMTB state. Installing Q-HEN Direct and wiping data remain separate steps.

## Usage

Run these commands from the tool directory. Angle-bracket values are placeholders:

```powershell
$env:SERIAL = '<PORTAL_IP>:<ADB_PORT>'
# If adb is not on PATH, set it explicitly: $env:ADB = '<ADB_EXECUTABLE>'
$py = '<PYTHON_WITH_CRYPTOGRAPHY>'

# Status (read-only)
& $py -I .\qhen_kmtb.py status

# On first run (or when out/ assets are missing/invalid), the tool automatically does:
#   GENERATE_KEY -> operation-object over-read to leak the plaintext key -> live ENCRYPT/DECRYPT probe -> dump to out/

# Force a fresh per-device blob/key pair to be generated and dumped (does not read/write KMTB)
& $py -I .\qhen_kmtb.py bootstrap

# Back up the current KMTB to the host
& $py -I .\qhen_kmtb.py backup

# Prepare and validate the Q-HEN unlock target without writing the device
& $py -I .\qhen_kmtb.py unlock --dry-run

# Back up -> write Q-HEN unlock state -> verify by readback
# Add --i-understand-risk only if you understand the risk and can recover by opening/desoldering the eMMC
& $py -I .\qhen_kmtb.py unlock --i-understand-risk

# Restore: default source is backups/latest.json; an explicit file can be supplied
& $py -I .\qhen_kmtb.py restore --i-understand-risk
& $py -I .\qhen_kmtb.py restore --i-understand-risk --from .\backups\<BACKUP_FILE>
```

The device serial can also be passed as `--serial <PORTAL_IP>:<ADB_PORT>`. If neither `SERIAL` nor `--serial` is set, the tool refuses to run. `--adb` takes precedence over the `ADB` environment variable, then `adb` on `PATH`, then an Android SDK installation under `LOCALAPPDATA`.

Other options: `--backup-dir`, `--log-dir`, `--refresh-addresses`, `--refresh-bootstrap`, `--skip-build-check`, and `--i-understand-risk`. `--refresh-bootstrap` forces a fresh keyblob/key pair even with normal commands. `--i-understand-risk` is required only for actual writes (non-dry-run `unlock`, and `restore`).

### Q-HEN changes written by `unlock`

`unlock` reads the current KMTB and preserves all other OEM bytes. It only changes:

```text
is_unlocked            0x00d  = 1
user_public_key_length 0x094  = 1032
user_public_key        0x098  = testkey_rsa4096.avbpubkey (2048-byte slot zeroed first)
rollback_index[32]     0x898  = all zero
```

`is_unlock_critical` keeps its original value (Q-HEN's `provision_unlock_and_testkey_with` does not set it).

Before writing, the tool always saves `kmtb_pre_unlock_*.bin` and fsyncs it. After writing, it verifies a byte-for-byte readback. `restore` defaults to the most recent `backup`/`pre_unlock` state; make sure the installed boot chain matches the target KMTB state before restoring.

## Automatic generation and verification of the leak keyblob

The heap-leak and arbitrary-read primitives require a "KeyMint keyblob + known plaintext AES key" pair. The tool no longer ships a fixed blob and does not hardcode an AES key in source. On the first run it does the following:

1. Send `GENERATE_KEY (0x2108)` to the running KeyMint TA with fixed attributes: AES-128, ECB, `PURPOSE=[0,1]`, `PADDING=[64,1]`, `NO_AUTH_REQUIRED=1`, and no `APPLICATION_ID`. The result is a 194-byte `KMKD` keyblob, wrapped by that device's KeyMint master key.
2. Use that fresh keyblob as the target for the operation-object over-read: first run a safe geometry self-test for `S=O-0x1140`, then modify `BUFLEN` through a forged `GET_KEY_CHARACTERISTICS` and `FINISH` to obtain the encrypted heap window. Decrypt it inside the TA with a `PURPOSE=1` operation on the same keyblob, then extract the raw 16-byte key from the window and verify it with `AES_K(P)==C`.
3. Try a set of verified heap layouts in order (`fill11+blocker+z2`, `fill12`, `fill8+blocker+z2`, and others). The first normally succeeds on a fresh TA; after earlier commands have used the TA, the tool falls back to other filler counts instead of relying on a single heap layout.
4. Run a live ENCRYPT and DECRYPT probe using ordinary `BEGIN/UPDATE/FINISH` operations to confirm that the blob works and the key matches. Then atomically write `out/ecb_bothpad_blob.bin` and `out/ecb_bothpad_key.json` using temporary files and `os.replace`. The JSON includes `blob_sha256` and `key_sha256`.
5. On later runs, first check the local files, `blob_sha256`, and `key_sha256`, then run the live probe. Missing files, corruption, or a probe mismatch trigger automatic regeneration. Temporary filler/blocker keys are deleted with `DELETE_KEY (0x210D)` after their operations finish; only the active helper keyblob is retained, preventing key accumulation from changing later heap layouts.

The keyblob is bound to one device and cannot be used on another. Do not distribute a real device's `out/` files as generic assets; when moving to another device, the tool can either regenerate automatically or you can delete the two generated files under `out/` and run `bootstrap` or `status`.

## Offsets and reboots

- KMTB offsets follow the official ABL `DeviceInfo.h` fixed layout: `0x00d`, `0x094`, `0x098`, `0x898`, etc. `parse_kmtb.py` parses the complete structure.
- The TA base addresses (image / libqsee / heap) **are not fixed**: on each boot the tool automatically runs the bundled TA heap-leak/read primitives to derive them. Do not reuse addresses from an earlier boot. After the first success in a boot, they are cached by `/proc/sys/kernel/random/boot_id` and reused; after a reboot a new `boot_id` triggers another leak automatically.
- TA-internal relative offsets (`qsee_is_sw_fuse_blown` GOT `0x47188`, ret0 gadget `0x1c7c`, command-table entries `0x202 -> image+0x177d8` / `0x203 -> image+0x17adc`) are constants specific to this firmware build. The tool verifies the build ID, ret0 gadget bytes, and both command-table handler pointers, and refuses to continue on a mismatch.
- Each operation temporarily redirects the `qsee_is_sw_fuse_blown` GOT slot to `mov w0,wzr; ret` so the SW-fuse check fused at normal 8.0.0 boot is bypassed. After `K R` / `K W`, that GOT is restored first, then the ROP handler/GOT fields are restored.
- **After a reboot**: KMTB state written by the tool persists in RPMB, but DirtyFrag temporary root does not. Reacquire root before running the tool again. The tool re-leaks and caches the current boot's TA bases automatically; no manual address changes are needed.

## Verified scope and important limitations

- Verified on a real device:
  - automatic TA base leakage and successful `0x202` KMTB read after a reboot with a new `boot_id`;
  - boot-id address-cache reuse within the same boot;
  - `restore` (the `0x203` write path) using KMTB bytes identical to the current state, with byte-for-byte readback;
  - all temporary GOT/ROP modifications restored and verified, with normal Keymaster operations continuing to work.
- The intermediate state (only KMTB written, original boot chain still installed, then reboot) has not been tested. To reliably enter a Q-HEN environment, complete the Q-HEN Direct testkey-resigned boot chain.
- If the device currently has Q-HEN's testkey-signed boot chain installed, restoring a locked KMTB will make the next boot fail AVB. Confirm the boot chain matches the target state before restoring.
- The tool only modifies KMTB. It does not erase `metadata` or `userdata`, and does not modify GPT, `init_boot`, `recovery`, or `vbmeta`.

## Rebuilding the device binary

```powershell
$ndk = '<ANDROID_NDK_HOME>'
$clang = "$ndk\toolchains\llvm\prebuilt\<HOST_TAG>\bin\aarch64-linux-android21-clang.cmd"
& $clang -O2 -fPIE -pie -Wall -Wextra -o .\qhen_kmtb .\qhen_kmtb.c -ldl
```
