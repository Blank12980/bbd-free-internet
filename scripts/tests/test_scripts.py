"""Unit tests for BootFI repository utility and AI pipeline scripts."""

from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"


def load_script_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


audit_apk = load_script_module("audit_apk", SCRIPTS_DIR / "audit-apk.py")
check_hygiene = load_script_module("check_repo_hygiene", SCRIPTS_DIR / "check-repo-hygiene.py")
extract_notes = load_script_module("extract_release_notes", SCRIPTS_DIR / "extract-release-notes.py")

try:
    import numpy as np  # noqa: F401
    import torch  # noqa: F401

    HAS_TORCH_NUMPY = True
except ImportError:
    HAS_TORCH_NUMPY = False

sim2real = load_script_module("sim2real_pipeline", SCRIPTS_DIR / "ai" / "sim2real_pipeline.py")


def make_synthetic_elf(
    *,
    ei_class: int = 2,
    little_endian: bool = True,
    pt_load_aligns: list[int] | None = None,
    section_names: list[str] | None = None,
) -> bytes:
    """Build a minimal synthetic ELF32/ELF64 binary for audit-apk.py tests."""
    endian = "<" if little_endian else ">"
    aligns = [0x4000] if pt_load_aligns is None else pt_load_aligns
    sec_names = [".text"] if section_names is None else section_names

    if ei_class == 2:
        ehdr_size = 64
        phentsize = 56
        shentsize = 64
    elif ei_class == 1:
        ehdr_size = 52
        phentsize = 32
        shentsize = 40
    else:
        buf = bytearray(64)
        buf[:6] = bytes([0x7F, ord("E"), ord("L"), ord("F"), ei_class, 1 if little_endian else 2])
        return bytes(buf)

    phoff = ehdr_size
    ph_table = bytearray()
    for p_align in aligns:
        ent = bytearray(phentsize)
        struct.pack_into(f"{endian}I", ent, 0, 1)  # PT_LOAD
        if ei_class == 2:
            struct.pack_into(f"{endian}Q", ent, 48, p_align)
        else:
            struct.pack_into(f"{endian}I", ent, 28, p_align)
        ph_table.extend(ent)

    strtab = bytearray(b"\x00")
    sh_name_offsets: list[int] = [0]  # null section 0
    for nm in sec_names:
        sh_name_offsets.append(len(strtab))
        strtab.extend(nm.encode("ascii") + b"\x00")
    shstr_name_off = len(strtab)
    strtab.extend(b".shstrtab\x00")

    shstr_off = phoff + len(ph_table)
    shoff = shstr_off + len(strtab)
    shnum = len(sh_name_offsets) + 1
    shstrndx = shnum - 1

    sh_table = bytearray()
    for off in sh_name_offsets:
        ent = bytearray(shentsize)
        struct.pack_into(f"{endian}I", ent, 0, off)
        sh_table.extend(ent)
    # .shstrtab header
    shstr_hdr = bytearray(shentsize)
    struct.pack_into(f"{endian}I", shstr_hdr, 0, shstr_name_off)
    if ei_class == 2:
        struct.pack_into(f"{endian}Q", shstr_hdr, 24, shstr_off)
        struct.pack_into(f"{endian}Q", shstr_hdr, 32, len(strtab))
    else:
        struct.pack_into(f"{endian}I", shstr_hdr, 16, shstr_off)
        struct.pack_into(f"{endian}I", shstr_hdr, 20, len(strtab))
    sh_table.extend(shstr_hdr)

    ehdr = bytearray(ehdr_size)
    ehdr[:6] = bytes([0x7F, ord("E"), ord("L"), ord("F"), ei_class, 1 if little_endian else 2])
    if ei_class == 2:
        struct.pack_into(f"{endian}QQ", ehdr, 32, phoff, shoff)
        struct.pack_into(f"{endian}HHHHH", ehdr, 54, phentsize, len(aligns), shentsize, shnum, shstrndx)
    else:
        struct.pack_into(f"{endian}II", ehdr, 28, phoff, shoff)
        struct.pack_into(f"{endian}HHHHH", ehdr, 42, phentsize, len(aligns), shentsize, shnum, shstrndx)

    return bytes(ehdr + ph_table + strtab + sh_table)


def write_test_apk(
    path: pathlib.Path,
    *,
    abis: tuple[str, ...] = ("arm64-v8a", "x86_64", "armeabi-v7a"),
    align_16k_zip: bool = True,
    compress_type: int = zipfile.ZIP_STORED,
    elf_align: int = 0x4000,
    section_names: list[str] | None = None,
    extra_entries: list[tuple[str, bytes]] | None = None,
    duplicate_entry: str | None = None,
    append_v2_sig: bool = False,
) -> None:
    """Create a synthetic APK archive covering debug, unsigned-release, and signed modes."""
    raw_so_64 = make_synthetic_elf(ei_class=2, pt_load_aligns=[elf_align], section_names=section_names)
    raw_so_32 = make_synthetic_elf(ei_class=1, pt_load_aligns=[elf_align], section_names=section_names)

    with zipfile.ZipFile(path, "w") as zf:
        if extra_entries:
            for name, payload in extra_entries:
                zf.writestr(name, payload)
        for abi in abis:
            arcname = f"lib/{abi}/libbootfi_jni.so"
            data = raw_so_32 if abi == "armeabi-v7a" else raw_so_64
            zi = zipfile.ZipInfo(arcname)
            zi.compress_type = compress_type if abi != "armeabi-v7a" else zipfile.ZIP_DEFLATED
            if align_16k_zip and zi.compress_type == zipfile.ZIP_STORED and abi != "armeabi-v7a":
                # Pad the local header extra field so the payload lands on a 16 KB boundary.
                cur_offset = zf.fp.tell()
                header_no_extra = cur_offset + 30 + len(arcname.encode("utf-8"))
                pad = (16384 - (header_no_extra % 16384)) % 16384
                if 0 < pad < 4:
                    pad += 16384
                if pad >= 4:
                    zi.extra = struct.pack("<HH", 0xD935, pad - 4) + (b"\x00" * (pad - 4))
            zf.writestr(zi, data)
        if duplicate_entry is not None:
            zf.writestr(duplicate_entry, b"dup")

    if append_v2_sig:
        raw = bytearray(path.read_bytes())
        eocd_off = raw.rfind(b"PK\x05\x06")
        cd_offset = struct.unpack_from("<I", raw, eocd_off + 16)[0]
        # Minimal valid APK Sig Block 42 wrapper: size(8) + id/val(16) + size(8) + magic(16)
        payload = struct.pack("<Q", 0x01020304) + (b"\x00" * 8)
        block_size = len(payload) + 8 + 16  # excludes leading size field
        sig_block = struct.pack("<Q", block_size) + payload + struct.pack("<Q", block_size) + b"APK Sig Block 42"
        new_cd_offset = cd_offset + len(sig_block)
        struct.pack_into("<I", raw, eocd_off + 16, new_cd_offset)
        path.write_bytes(bytes(raw[:cd_offset]) + sig_block + bytes(raw[cd_offset:]))


class AuditApkTests(unittest.TestCase):
    def test_check_elf_16k_and_stripped_variants(self) -> None:
        self.assertIn("invalid ELF header", audit_apk.check_elf_16k_and_stripped(b"bad", "a.so", True, True)[0])
        bad_cls = make_synthetic_elf(ei_class=3)
        self.assertIn("unsupported ELF class", audit_apk.check_elf_16k_and_stripped(bad_cls, "a.so", True, True)[0])

        # Valid ELF64 LE and BE
        self.assertEqual(audit_apk.check_elf_16k_and_stripped(make_synthetic_elf(ei_class=2, little_endian=True), "a.so", True, True), [])
        self.assertEqual(audit_apk.check_elf_16k_and_stripped(make_synthetic_elf(ei_class=2, little_endian=False), "a.so", True, True), [])
        # Valid ELF32 LE
        self.assertEqual(audit_apk.check_elf_16k_and_stripped(make_synthetic_elf(ei_class=1, pt_load_aligns=[0x4000]), "b.so", True, True), [])

        # Misaligned PT_LOAD and missing PT_LOAD
        misaligned = make_synthetic_elf(ei_class=2, pt_load_aligns=[0x1000])
        self.assertTrue(any("p_align=0x1000" in e for e in audit_apk.check_elf_16k_and_stripped(misaligned, "a.so", True, False)))
        no_load = make_synthetic_elf(ei_class=2, pt_load_aligns=[])
        self.assertTrue(any("no PT_LOAD" in e for e in audit_apk.check_elf_16k_and_stripped(no_load, "a.so", True, False)))

        # Unstripped DWARF sections rejected only when require_stripped=True
        for dbg_sec in (".debug_info", ".zdebug_str"):
            unstripped = make_synthetic_elf(ei_class=2, section_names=[dbg_sec])
            self.assertEqual(audit_apk.check_elf_16k_and_stripped(unstripped, "a.so", True, False), [])
            errs = audit_apk.check_elf_16k_and_stripped(unstripped, "a.so", True, True)
            self.assertTrue(any(dbg_sec in e for e in errs))

        # Truncated PHT, SHT, and shstrtab
        trunc_pht = bytearray(make_synthetic_elf(ei_class=2))
        struct.pack_into("<Q", trunc_pht, 32, len(trunc_pht) + 100)
        self.assertTrue(any("program header" in e for e in audit_apk.check_elf_16k_and_stripped(bytes(trunc_pht), "a.so", True, False)))

        trunc_sht = bytearray(make_synthetic_elf(ei_class=2))
        struct.pack_into("<Q", trunc_sht, 40, len(trunc_sht) + 100)
        self.assertTrue(any("section header" in e for e in audit_apk.check_elf_16k_and_stripped(bytes(trunc_sht), "a.so", False, True)))

        trunc_str = bytearray(make_synthetic_elf(ei_class=2))
        e_shoff = struct.unpack_from("<Q", trunc_str, 40)[0]
        struct.pack_into("<Q", trunc_str, e_shoff + 64 * 2 + 32, 999999)
        self.assertTrue(any("shstrtab" in e for e in audit_apk.check_elf_16k_and_stripped(bytes(trunc_str), "a.so", False, True)))

    def test_zip_offset_and_signature_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = pathlib.Path(tmp) / "test.apk"
            write_test_apk(apk, append_v2_sig=True)
            data = apk.read_bytes()
            with zipfile.ZipFile(apk, "r") as zf:
                info = zf.getinfo("lib/arm64-v8a/libbootfi_jni.so")
                off = audit_apk.zip_entry_payload_offset(data, info)
                self.assertIsNotNone(off)
                self.assertEqual(off % 16384, 0)
            self.assertIsNone(audit_apk.zip_entry_payload_offset(b"corrupt", info))
            self.assertTrue(audit_apk.has_apk_signature(data, set()))
            self.assertTrue(audit_apk.has_apk_signature(b"", {"META-INF/CERT.RSA"}))
            self.assertTrue(audit_apk.has_apk_signature(b"", {"META-INF/CERT.EC"}))
            self.assertTrue(audit_apk.has_apk_signature(b"", {"META-INF/CERT.DSA"}))
            self.assertFalse(audit_apk.has_apk_signature(b"", {"classes.dex"}))

            # Mismatched APK Sig Block head/tail sizes must return False.
            bad_sig = bytearray(data)
            eocd_off = bad_sig.rfind(b"PK\x05\x06")
            cd_offset = struct.unpack_from("<I", bad_sig, eocd_off + 16)[0]
            struct.pack_into("<Q", bad_sig, cd_offset - 24, 999)
            self.assertFalse(audit_apk.has_apk_signature(bytes(bad_sig), set()))

    def test_main_cli_modes_and_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)

            # Missing APK -> exit 2
            with mock.patch.object(sys, "argv", ["audit-apk.py", str(tmp_dir / "missing.apk")]):
                with redirect_stderr(io.StringIO()):
                    self.assertEqual(audit_apk.main(), 2)

            # Valid DEBUG APK -> exit 0
            dbg = tmp_dir / "debug.apk"
            write_test_apk(dbg, align_16k_zip=False, section_names=[".debug_info"])
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["audit-apk.py", str(dbg)]):
                with redirect_stdout(out):
                    self.assertEqual(audit_apk.main(), 0)
            self.assertIn("[DEBUG]", out.getvalue())

            # Valid UNSIGNED-RELEASE -> exit 0
            urel = tmp_dir / "unsigned.apk"
            write_test_apk(urel, align_16k_zip=True)
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["audit-apk.py", "--unsigned-release", str(urel)]):
                with redirect_stdout(out):
                    self.assertEqual(audit_apk.main(), 0)
            self.assertIn("[UNSIGNED-RELEASE]", out.getvalue())

            # Unsigned passed with --release -> exit 1
            err = io.StringIO()
            with mock.patch.object(sys, "argv", ["audit-apk.py", "--release", str(urel)]):
                with redirect_stderr(err):
                    self.assertEqual(audit_apk.main(), 1)
            self.assertIn("no v1/v2/v3 signature", err.getvalue())

            # Valid signed RELEASE -> exit 0
            rel = tmp_dir / "release.apk"
            write_test_apk(rel, align_16k_zip=True, append_v2_sig=True)
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["audit-apk.py", "--release", str(rel)]):
                with redirect_stdout(out):
                    self.assertEqual(audit_apk.main(), 0)
            self.assertIn("[RELEASE]", out.getvalue())

            # Misaligned ZIP payload in --unsigned-release -> exit 1
            mis = tmp_dir / "misaligned.apk"
            write_test_apk(mis, align_16k_zip=False)
            err = io.StringIO()
            with mock.patch.object(sys, "argv", ["audit-apk.py", "--unsigned-release", str(mis)]):
                with redirect_stderr(err):
                    self.assertEqual(audit_apk.main(), 1)
            self.assertIn("not 16 KB aligned", err.getvalue())

            # Compressed 64-bit .so, missing ABI, forbidden secret file, duplicate entry -> exit 1
            bad = tmp_dir / "bad.apk"
            write_test_apk(
                bad,
                abis=("arm64-v8a",),
                compress_type=zipfile.ZIP_DEFLATED,
                extra_entries=[("assets/secret.jks", b"key"), ("assets/a.env", b"TOK=1")],
                duplicate_entry="assets/secret.jks",
            )
            err = io.StringIO()
            with mock.patch.object(sys, "argv", ["audit-apk.py", str(bad)]):
                with redirect_stderr(err):
                    self.assertEqual(audit_apk.main(), 1)
            msg = err.getvalue()
            self.assertIn("Duplicate ZIP entry", msg)
            self.assertIn("Forbidden secret/key file", msg)
            self.assertIn("expected uncompressed STORED", msg)
            self.assertIn("Missing native library for ABI: x86_64", msg)


class RepoHygieneTests(unittest.TestCase):
    def _run_with_files(self, files: list[str]) -> tuple[int, str, str]:
        payload = ("\0".join(files) + "\0").encode("utf-8")
        fake_res = subprocess.CompletedProcess(args=["git", "ls-files", "-z"], returncode=0, stdout=payload)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(check_hygiene.subprocess, "run", return_value=fake_res):
            with redirect_stdout(out), redirect_stderr(err):
                rc = check_hygiene.main()
        return rc, out.getvalue(), err.getvalue()

    def test_clean_and_actual_repo_index(self) -> None:
        rc, out, err = self._run_with_files(["README.md", "core/bootfi-model/src/lib.rs", ""])
        self.assertEqual(rc, 0)
        self.assertIn("PASSED", out)
        self.assertEqual(err, "")

        # Verify against the real workspace Git index.
        real_out = io.StringIO()
        with redirect_stdout(real_out):
            self.assertEqual(check_hygiene.main(), 0)

    def test_detects_dev_and_banned_agent_files(self) -> None:
        cases = [
            ("dev", "Tracked /dev/ path"),
            ("dev/scratch.py", "Tracked /dev/ path"),
            ("AGENTS.md", "Banned local agent file"),
            ("nested/CLAUDE.md", "Banned local agent file"),
            (".mcp.json", "Banned local agent file"),
            (".github/copilot-instructions.md", "Banned local agent file"),
            (".claude/settings.json", "Banned local agent dir/file"),
            (".cursor/rules", "Banned local agent dir/file"),
            (".github/instructions/foo.md", "Banned local agent workflow path"),
            (".github/prompts/bar.md", "Banned local agent workflow path"),
            (".github/agents/baz.md", "Banned local agent workflow path"),
        ]
        for path, expected in cases:
            rc, _out, err = self._run_with_files([path])
            self.assertEqual(rc, 1, f"Expected failure for {path}")
            self.assertIn(expected, err)


class ExtractReleaseNotesTests(unittest.TestCase):
    SAMPLE = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n- wip\n\n"
        "## [1.2.3] - 2026-12-20\n\n"
        "- Added feature A\n"
        "- Fixed bug B\n\n"
        "## [1.2.2]\n\n"
        "- Patch note\n\n"
        "## [1.2.1]\n\n"
        "## [1.2.0]\n"
        "- Older note\n"
    )

    def test_extract_section_cases(self) -> None:
        self.assertEqual(
            extract_notes.extract_section(self.SAMPLE, "1.2.3"),
            "- Added feature A\n- Fixed bug B",
        )
        self.assertEqual(
            extract_notes.extract_section(self.SAMPLE, "1.2.2"),
            "- Patch note",
        )
        with self.assertRaisesRegex(ValueError, "not found"):
            extract_notes.extract_section(self.SAMPLE, "9.9.9")
        with self.assertRaisesRegex(ValueError, "is empty"):
            extract_notes.extract_section(self.SAMPLE, "1.2.1")

    def test_main_stdout_file_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cl = pathlib.Path(tmp) / "CHANGELOG.md"
            cl.write_text(self.SAMPLE, encoding="utf-8")

            # Print to stdout with v-prefix
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["extract-release-notes.py", "v1.2.3", "--changelog", str(cl)]):
                with redirect_stdout(out):
                    self.assertEqual(extract_notes.main(), 0)
            self.assertIn("## Изменено в v1.2.3", out.getvalue())
            self.assertIn("- Added feature A", out.getvalue())

            # Write to nested output path without v-prefix
            dst = pathlib.Path(tmp) / "nested" / "notes.md"
            with mock.patch.object(sys, "argv", ["extract-release-notes.py", "1.2.2", str(dst), "--changelog", str(cl)]):
                self.assertEqual(extract_notes.main(), 0)
            written = dst.read_text(encoding="utf-8")
            self.assertIn("## Изменено в v1.2.2", written)
            self.assertIn("- Patch note", written)

            # Empty tag, missing file, missing section -> exit 1
            for argv in (
                ["extract-release-notes.py", "v", "--changelog", str(cl)],
                ["extract-release-notes.py", "1.2.3", "--changelog", str(tmp) + "/missing.md"],
                ["extract-release-notes.py", "9.9.9", "--changelog", str(cl)],
            ):
                err = io.StringIO()
                with mock.patch.object(sys, "argv", argv):
                    with redirect_stderr(err):
                        self.assertEqual(extract_notes.main(), 1)


class Sim2RealParityAndExportTests(unittest.TestCase):
    def test_strategy_catalog_matches_rust_nano_model_verbatim(self) -> None:
        import re

        rust_src = (REPO_ROOT / "core" / "bootfi-model" / "src" / "nano_model.rs").read_text(encoding="utf-8")
        match = re.search(
            r"pub const NANO_STRATEGY_CATALOG:.*?=\s*\[(.*?)\];",
            rust_src,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        rust_entries = re.findall(r'\("([^"]+)",\s*"([^"]+)"\)', match.group(1))
        self.assertEqual(len(rust_entries), 16)
        py_entries = [(name, ir) for _slot, name, ir in sim2real.STRATEGY_CATALOG]
        self.assertEqual(py_entries, rust_entries)
        self.assertEqual(py_entries[10][0], "sni_micro_ladder")

    def test_telemetry_feature_vector_jsonl_loader_and_rust_export(self) -> None:
        import gzip

        ev_base = {
            "episode_id": "ep1",
            "net": {"transport": "cellular", "ip_family": "v6", "mtu": 1420},
            "target": {"protocol": "tls13", "ch_bytes": 1100},
            "action": {"strategy_ir": "v1:1000", "is_direct_baseline": True},
            "outcome": {"ok": False, "fail_kind": "rst", "dns_hijacked": False},
            "metrics": {"syn_rtt_ms": 40.0, "fail_or_ttfb_ms": 10.0, "bytes_recv": 0, "tcp_retrans": 2},
            "diag": {"root_cause": "tspu_sni_rst", "diff_outcome": "neutral_ok_target_rst"},
        }
        vec = sim2real.telemetry_v2_event_to_features(ev_base)
        self.assertEqual(len(vec), 24)
        self.assertEqual(vec[0], 1.0)  # cellular
        self.assertEqual(vec[1], 1.0)  # ipv6
        self.assertAlmostEqual(vec[2], (1420.0 - 1280.0) / 220.0, places=5)
        self.assertEqual(vec[3], 1.0)  # tls
        self.assertEqual(vec[8], 1.0)  # pq/ech
        self.assertEqual(vec[13], 1.0)  # rst
        self.assertEqual(vec[22], 1.0)  # diff_neutral

        ev_win = {
            "episode_id": "ep1",
            "action": {"strategy_ir": "v1:1121120308", "is_direct_baseline": False},
            "outcome": {"ok": True},
            "diag": {"root_cause": "tspu_sni_rst"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            plain_path = pathlib.Path(tmp) / "ep.jsonl"
            gz_path = pathlib.Path(tmp) / "ep.jsonl.gz"
            content = json.dumps(ev_base) + "\n" + json.dumps(ev_win) + "\n"
            plain_path.write_text(content, encoding="utf-8")
            with gzip.open(gz_path, "wt", encoding="utf-8") as gz_f:
                gz_f.write(content)

            for p in (str(plain_path), str(gz_path)):
                xs, y_rc, y_probe, y_strat = sim2real.load_telemetry_jsonl_dataset([p])
                self.assertEqual(len(xs), 1)
                self.assertEqual(len(xs[0]), 24)
                self.assertEqual(y_rc, [1])
                self.assertEqual(y_probe, [0])
                self.assertEqual(y_strat[0][10], 1.0)

        doc = {
            "model_version": "nano-v0.1-test",
            "layers": {
                "fc1": {"scale": 0.01, "weights_i8": [0] * (48 * 24), "bias_f32": [0.0] * 48},
                "fc2": {"scale": 0.02, "weights_i8": [1] * (32 * 48), "bias_f32": [0.1] * 32},
                "out": {"scale": 0.03, "weights_i8": [-1] * (34 * 32), "bias_f32": [-0.2] * 34},
            },
        }
        rs = sim2real.format_nano_weights_rust(doc)
        self.assertIn("const FC1_SCALE: f32 = 0.01000000;", rs)
        self.assertIn("const FC1_W: [i8; NANO_H1_DIM * NANO_INPUT_DIM]", rs)
        self.assertIn("const OUT_B: [f32; NANO_OUT_DIM]", rs)


@unittest.skipUnless(HAS_TORCH_NUMPY, "requires numpy and torch")
class Sim2RealPipelineTests(unittest.TestCase):
    def test_dataset_models_quantization_and_cli_smoke(self) -> None:
        X, y_rc, y_probe, y_strat, asn_ids = sim2real.generate_sim_dataset(n_samples=300, n_asns=12, seed=7)
        self.assertEqual(X.shape, (300, 24))
        self.assertEqual(y_rc.shape, (300,))
        self.assertEqual(y_probe.shape, (300,))
        self.assertEqual(y_strat.shape, (300, len(sim2real.STRATEGY_CATALOG)))
        self.assertEqual(asn_ids.shape, (300,))
        self.assertEqual(X.dtype, np.float32)
        self.assertTrue(np.all(np.isfinite(X)))
        self.assertTrue(np.all((y_rc >= 0) & (y_rc < len(sim2real.ROOT_CAUSES))))
        self.assertTrue(np.all((y_probe >= 0) & (y_probe < 6)))
        self.assertGreaterEqual(len(set(y_rc.tolist())), 6)

        inp = torch.zeros((4, 24), dtype=torch.float32)
        for model in (sim2real.BootfiBaseNet(), sim2real.BootfiNanoNet()):
            l_rc, l_pr, l_st = model(inp)
            self.assertEqual(tuple(l_rc.shape), (4, 12))
            self.assertEqual(tuple(l_pr.shape), (4, 6))
            self.assertEqual(tuple(l_st.shape), (4, 16))

        arr = np.array([-2.0, -0.5, 0.0, 1.0, 3.0], dtype=np.float32)
        q, scale = sim2real.quantize_i8(arr)
        self.assertEqual(q.dtype, np.int8)
        self.assertTrue(np.all((q >= -127) & (q <= 127)))
        self.assertLess(np.max(np.abs(q.astype(np.float32) * scale - arr)), 0.05)

        q0, scale0 = sim2real.quantize_i8(np.zeros((3, 3), dtype=np.float32))
        self.assertTrue(np.all(q0 == 0))
        self.assertGreater(scale0, 0.0)

        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with mock.patch.object(
                sys,
                "argv",
                [
                    "sim2real_pipeline.py",
                    "--episodes",
                    "240",
                    "--epochs-base",
                    "1",
                    "--epochs-nano",
                    "1",
                    "--seed",
                    "7",
                    "--out-dir",
                    tmp,
                ],
            ):
                with redirect_stdout(out):
                    sim2real.main()
            self.assertIn("Done in", out.getvalue())
            pt_path = pathlib.Path(tmp) / "bootfi_base_v0_1.pt"
            json_path = pathlib.Path(tmp) / "bootfi_nano_v0_1.json"
            self.assertTrue(pt_path.is_file())
            self.assertTrue(json_path.is_file())
            meta = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(meta["model_version"], "nano-v0.1-sim2real")
            self.assertGreater(meta["total_bytes"], 0)
            self.assertEqual(set(meta["layers"].keys()), {"fc1", "fc2", "out"})


class PersonalGatewayAssetSyncTests(unittest.TestCase):
    def test_android_assets_match_personal_gateway_src(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parent.parent.parent
        src_dir = repo_root / "workers" / "personal-gateway" / "src"
        asset_dir = repo_root / "android" / "app" / "src" / "main" / "assets" / "personal_gateway"
        self.assertTrue(src_dir.is_dir(), f"Missing {src_dir}")
        self.assertTrue(asset_dir.is_dir(), f"Missing {asset_dir}")
        src_files = sorted(p.name for p in src_dir.glob("*.js"))
        asset_files = sorted(p.name for p in asset_dir.glob("*.js"))
        self.assertEqual(src_files, asset_files)
        self.assertGreaterEqual(len(src_files), 10)
        for name in src_files:
            src_text = (src_dir / name).read_text(encoding="utf-8").replace("\r\n", "\n")
            asset_text = (asset_dir / name).read_text(encoding="utf-8").replace("\r\n", "\n")
            self.assertEqual(
                src_text,
                asset_text,
                f"Asset {name} diverged from workers/personal-gateway/src/{name}",
            )


if __name__ == "__main__":
    unittest.main()
