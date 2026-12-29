import argparse
import sys
from pathlib import Path

from . import __version__
from .patterns import DEFAULT_PATTERNS, LOOSE_PATTERN
from .reporter import print_matches, write_json
from .scanner import DEFAULT_MAX_SIZE, DEFAULT_DECODE_DEPTH, scan_target


def _parse_size_mb(value: str) -> int:
    try:
        mb = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("ukuran harus berupa angka (MB)")
    if mb <= 0:
        raise argparse.ArgumentTypeError("ukuran harus > 0")
    return int(mb * 1024 * 1024)


def _parse_decode_depth(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("decode-depth harus berupa angka bulat")
    if n < 1 or n > 5:
        raise argparse.ArgumentTypeError("decode-depth harus antara 1 sampai 5")
    return n


def build_parser():
    p = argparse.ArgumentParser(
        prog="flagfinder",
        description=(
            "Cari flag CTF/LKS di file, folder, arsip, biner, dokumen Office, SQLite, dan PCAP. "
            "Cocok untuk lomba LKS Cyber Security maupun Capture The Flag (CTF). "
            "Mendukung pola custom, decode berlapis (base64/base58/hex/rot13/rot47/url/caesar/xor/dsb), "
            "scan arsip, metadata gambar, dan strings UTF-16."
        ),
    )
    p.add_argument("targets", nargs="*", help="File/folder yang akan dipindai (gunakan - untuk stdin)")
    p.add_argument(
        "-p", "--pattern", action="append", default=[],
        help="Regex pola flag tambahan (bisa dipakai berulang). Contoh: -p 'KKN\\{[^}]+\\}'",
    )
    p.add_argument(
        "--loose", action="store_true",
        help=f"Mode longgar: cocokkan pola umum kata{{...}} ({LOOSE_PATTERN})",
    )
    p.add_argument(
        "-e", "--ext", action="append", default=[],
        help="Filter ekstensi file, mis. -e txt -e log -e pcap (bisa berulang)",
    )
    p.add_argument(
        "--max-size", type=_parse_size_mb, default=DEFAULT_MAX_SIZE,
        help="Batas ukuran file yang dipindai dalam MB (default: 20)",
    )
    p.add_argument(
        "--no-decode", action="store_true",
        help="Nonaktifkan percobaan decode otomatis (base64/hex/rot13/url/caesar/xor/dsb)",
    )
    p.add_argument(
        "--decode-depth", type=_parse_decode_depth, default=DEFAULT_DECODE_DEPTH,
        help="Kedalaman decode berlapis (1-5, default: 3). Contoh: base64->base64",
    )
    p.add_argument(
        "--deep", action="store_true",
        help="Mode scan lebih dalam (lebih banyak token/calon decode, default depth minimal 4)",
    )
    p.add_argument(
        "--hidden", action="store_true",
        help="Ikut memindai file/folder tersembunyi (diawali titik)",
    )
    p.add_argument(
        "--json", metavar="FILE", dest="json_out",
        help="Simpan hasil ke file JSON",
    )
    p.add_argument(
        "--no-color", action="store_true",
        help="Nonaktifkan warna pada output",
    )
    p.add_argument(
        "-q", "--quiet", action="store_true",
        help="Hanya tampilkan flag yang ditemukan (ringkasan ke stderr)",
    )
    p.add_argument(
        "--list-patterns", action="store_true",
        help="Tampilkan pola default lalu keluar",
    )
    p.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}",
    )
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_patterns:
        print("Pola default:")
        for p in DEFAULT_PATTERNS:
            print(f"  - {p}")
        print(f"\nPola mode --loose:\n  - {LOOSE_PATTERN}")
        return 0

    targets = args.targets
    if not targets:
        parser.error("target wajib diisi (file/folder, atau - untuk stdin)")

    # Normalisasi ekstensi (--ext bisa "txt,log" atau berulang)
    exts = []
    for item in args.ext:
        for part in item.split(","):
            part = part.strip()
            if part:
                exts.append(part)

    all_matches = []
    merged_stats = {
        "target": ", ".join(targets),
        "files_scanned": 0,
        "files_with_matches": 0,
        "matches": 0,
        "errors": 0,
    }
    seen_keys = set()
    files_with_hits = set()

    decode_depth = args.decode_depth
    if args.deep and decode_depth < 4:
        decode_depth = 4

    try:
        for raw_target in targets:
            if raw_target == "-":
                data = sys.stdin.buffer.read()
                from .scanner import scan_bytes
                matches, stats = scan_bytes(
                    data,
                    source_name="<stdin>",
                    custom_patterns=args.pattern or None,
                    loose=args.loose,
                    do_decode=not args.no_decode,
                    decode_depth=decode_depth,
                    deep=args.deep,
                )
            else:
                target = Path(raw_target)
                if not target.exists():
                    print(f"Error: target tidak ditemukan: {target}", file=sys.stderr)
                    merged_stats["errors"] += 1
                    continue
                matches, stats = scan_target(
                    target=target,
                    custom_patterns=args.pattern or None,
                    loose=args.loose,
                    extensions=exts or None,
                    include_hidden=args.hidden,
                    max_size=args.max_size,
                    do_decode=not args.no_decode,
                    decode_depth=decode_depth,
                    deep=args.deep,
                )

            for m in matches:
                k = (m.file, m.flag.lower(), m.encoding)
                if k in seen_keys:
                    continue
                seen_keys.add(k)
                all_matches.append(m)
                files_with_hits.add(m.file)

            merged_stats["files_scanned"] += stats.get("files_scanned", 0)
            merged_stats["errors"] += stats.get("errors", 0)
    except KeyboardInterrupt:
        print("\n[Dibatalkan oleh user]", file=sys.stderr)

    merged_stats["matches"] = len(all_matches)
    merged_stats["files_with_matches"] = len(files_with_hits)

    print_matches(all_matches, merged_stats, color=not args.no_color, quiet=args.quiet)

    if args.json_out:
        out = write_json(all_matches, merged_stats, args.json_out)
        if not args.quiet:
            print(f"Hasil JSON disimpan ke: {out}")

    return 0 if all_matches else 1
