#!/usr/bin/env python3
"""Audits built BootFI APK for ABIs, 16 KB ELF & ZIP alignment, stripping, signing, and secret hygiene."""

import argparse
import struct
import sys
import zipfile
from pathlib import Path

EXPECTED_ABIS = ("arm64-v8a", "x86_64", "armeabi-v7a")
ALIGN_16K_ABIS = ("arm64-v8a", "x86_64")
FORBIDDEN_SUFFIXES = (".jks", ".keystore", ".pem", ".key", ".p12", ".env")


def check_elf_16k_and_stripped(
    data: bytes, path: str, require_16k: bool, require_stripped: bool
) -> list[str]:
    errors: list[str] = []
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return [f"{path}: invalid ELF header"]
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">"

    if ei_class == 2:
        e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
        e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHHHH", data, 54
        )
        ph_type_fmt, ph_align_off, ph_align_fmt = "I", 48, "Q"
        sh_off_off, sh_size_off, sh_val_fmt = 24, 32, "Q"
    elif ei_class == 1:
        e_phoff, e_shoff = struct.unpack_from(f"{endian}II", data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHHHH", data, 42
        )
        ph_type_fmt, ph_align_off, ph_align_fmt = "I", 28, "I"
        sh_off_off, sh_size_off, sh_val_fmt = 16, 20, "I"
    else:
        return [f"{path}: unsupported ELF class EI_CLASS={ei_class}"]

    if require_16k:
        if e_phentsize < (56 if ei_class == 2 else 32) or (
            e_phoff + e_phnum * e_phentsize > len(data)
        ):
            errors.append(f"{path}: truncated ELF program header table")
        else:
            load_count = 0
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                p_type = struct.unpack_from(f"{endian}{ph_type_fmt}", data, off)[0]
                if p_type == 1:  # PT_LOAD
                    load_count += 1
                    p_align = struct.unpack_from(f"{endian}{ph_align_fmt}", data, off + ph_align_off)[0]
                    if p_align < 0x4000 or (p_align % 0x4000) != 0:
                        errors.append(f"{path}: PT_LOAD[{i}] p_align=0x{p_align:x} (< 16 KB 0x4000)")
            if load_count == 0:
                errors.append(f"{path}: no PT_LOAD segments found")

    if require_stripped and e_shoff > 0 and e_shnum > 0 and e_shstrndx < e_shnum:
        if e_shentsize < (64 if ei_class == 2 else 40) or (
            e_shoff + e_shnum * e_shentsize > len(data)
        ):
            errors.append(f"{path}: truncated ELF section header table")
        else:
            str_hdr = e_shoff + e_shstrndx * e_shentsize
            sh_offset = struct.unpack_from(f"{endian}{sh_val_fmt}", data, str_hdr + sh_off_off)[0]
            sh_size = struct.unpack_from(f"{endian}{sh_val_fmt}", data, str_hdr + sh_size_off)[0]
            if sh_offset + sh_size > len(data):
                errors.append(f"{path}: truncated ELF shstrtab section")
            else:
                strtab = data[sh_offset : sh_offset + sh_size]
                for i in range(e_shnum):
                    sh_name = struct.unpack_from(f"{endian}I", data, e_shoff + i * e_shentsize)[0]
                    if sh_name < len(strtab):
                        end = strtab.find(b"\x00", sh_name)
                        name = strtab[sh_name:end if end != -1 else len(strtab)].decode("ascii", "ignore")
                        if name.startswith(".debug_") or name.startswith(".zdebug_"):
                            errors.append(f"{path}: unstripped DWARF section '{name}' present in release")
                            break
    return errors


def zip_entry_payload_offset(apk_bytes: bytes, info: zipfile.ZipInfo) -> int | None:
    off = info.header_offset
    if off + 30 > len(apk_bytes) or apk_bytes[off : off + 4] != b"PK\x03\x04":
        return None
    fname_len, extra_len = struct.unpack_from("<HH", apk_bytes, off + 26)
    return off + 30 + fname_len + extra_len


def has_apk_signature(apk_bytes: bytes, seen_names: set[str]) -> bool:
    eocd_min = max(0, len(apk_bytes) - (65535 + 22))
    eocd_off = apk_bytes.rfind(b"PK\x05\x06", eocd_min)
    if eocd_off != -1 and eocd_off + 22 <= len(apk_bytes):
        cd_offset = struct.unpack_from("<I", apk_bytes, eocd_off + 16)[0]
        if cd_offset >= 32 and cd_offset <= eocd_off:
            if apk_bytes[cd_offset - 16 : cd_offset] == b"APK Sig Block 42":
                tail_size = struct.unpack_from("<Q", apk_bytes, cd_offset - 24)[0]
                if tail_size >= 24 and cd_offset >= tail_size + 8:
                    block_start = cd_offset - tail_size - 8
                    head_size = struct.unpack_from("<Q", apk_bytes, block_start)[0]
                    if head_size == tail_size:
                        return True
    return any(n.startswith("META-INF/") and (n.endswith(".RSA") or n.endswith(".EC") or n.endswith(".DSA")) for n in seen_names)


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit BootFI APK invariants.")
    parser.add_argument("apk", help="Path to APK file")
    parser.add_argument("--release", action="store_true", help="Enforce strict signed release gates")
    parser.add_argument(
        "--unsigned-release",
        action="store_true",
        help="Enforce release stripping and 16 KB ELF/ZIP alignment without requiring signature",
    )
    args = parser.parse_args()

    enforce_release_layout = args.release or args.unsigned_release

    apk_path = Path(args.apk)
    if not apk_path.is_file():
        print(f"APK not found: {apk_path}", file=sys.stderr)
        return 2

    apk_bytes = apk_path.read_bytes()
    errors: list[str] = []
    seen_names: set[str] = set()
    found_abis: set[str] = set()

    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if name in seen_names:
                errors.append(f"Duplicate ZIP entry: {name}")
            seen_names.add(name)

            lower = name.lower()
            if any(lower.endswith(ext) for ext in FORBIDDEN_SUFFIXES):
                errors.append(f"Forbidden secret/key file packaged in APK: {name}")

            if name.startswith("lib/") and name.endswith(".so"):
                parts = name.split("/")
                if len(parts) == 3:
                    abi = parts[1]
                    if parts[2] == "libbootfi_jni.so":
                        found_abis.add(abi)
                    data = zf.read(info)
                    is_16k = abi in ALIGN_16K_ABIS
                    errors.extend(
                        check_elf_16k_and_stripped(data, name, is_16k, enforce_release_layout)
                    )
                    if is_16k:
                        if info.compress_type != zipfile.ZIP_STORED:
                            errors.append(f"{name}: expected uncompressed STORED entry for 16 KB mmap")
                        payload_off = zip_entry_payload_offset(apk_bytes, info)
                        if enforce_release_layout:
                            if payload_off is None:
                                errors.append(
                                    f"{name}: invalid ZIP local header; cannot verify 16 KB alignment"
                                )
                            elif (payload_off % 16384) != 0:
                                errors.append(
                                    f"{name}: ZIP payload offset 0x{payload_off:x} is not 16 KB aligned (run zipalign -P 16)"
                                )

    for abi in EXPECTED_ABIS:
        if abi not in found_abis:
            errors.append(f"Missing native library for ABI: {abi}")

    if args.release:
        if not has_apk_signature(apk_bytes, seen_names):
            errors.append("Release APK has no v1/v2/v3 signature block")

    if errors:
        print("APK audit FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    size_mib = len(apk_bytes) / (1024 * 1024)
    if args.release:
        mode = "RELEASE"
    elif args.unsigned_release:
        mode = "UNSIGNED-RELEASE"
    else:
        mode = "DEBUG"
    print(
        f"APK audit PASSED [{mode}]: {apk_path} "
        f"({size_mib:.2f} MiB, ABIs: {', '.join(sorted(found_abis))}, 16 KB ELF verified)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
