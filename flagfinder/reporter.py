import json
import sys
from dataclasses import asdict

from . import __version__

USE_COLOR = sys.stdout.isatty()

COLORS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "green": "\033[32m",
    "cyan": "\033[36m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "magenta": "\033[35m",
}


def _c(text, color, enabled=True):
    if not enabled:
        return str(text)
    return f"{COLORS.get(color, '')}{text}{COLORS['reset']}"


def print_matches(matches, stats, color=None, quiet=False):
    """Print human-readable report to stdout."""
    if color is None:
        color = USE_COLOR

    if not quiet:
        print(_c("== flagfinder ==", "bold", color))
        print(_c(f"Target : {stats['target']}", "dim", color))
        print(_c(f"Scan   : {stats['files_scanned']} file(s)", "dim", color))
        print()

    if not matches:
        if not quiet:
            print(_c("Tidak ada flag ditemukan.", "yellow", color))
            _print_summary(stats, color, quiet=False)
        return

    # Kelompokkan per file agar mudah dibaca.
    by_file = {}
    for m in matches:
        by_file.setdefault(m.file, []).append(m)

    for file_path, items in by_file.items():
        print(_c(f"[FILE] {file_path}", "cyan", color))
        for m in items:
            enc = "" if m.encoding == "plain" else _c(f" ({m.encoding})", "magenta", color)
            print(f"  {_c('+', 'green', color)} {_c(m.flag, 'bold', color)}{enc}")
            meta = f"source: {m.source}"
            print(f"    {_c(meta, 'dim', color)}")
            if m.context:
                print(f"    {_c('ctx:', 'dim', color)} {m.context}")
        print()

    _print_summary(stats, color, quiet)


def _print_summary(stats, color, quiet):
    found = stats["matches"]
    label = "temuan" if found != 1 else "temuan"
    msg = (
        f"Selesai: {found} {label} dari {stats['files_with_matches']} file "
        f"({stats['files_scanned']} file dipindai, {stats['errors']} error)."
    )
    style = "green" if found else "yellow"
    if quiet:
        # di mode quiet, tetap tampilkan ringkasan singkat ke stderr agar stdout bersih
        print(msg, file=sys.stderr)
    else:
        print(_c(msg, style, color))


def write_json(matches, stats, output_path):
    payload = {
        "tool": "flagfinder",
        "version": __version__,
        "stats": stats,
        "matches": [asdict(m) for m in matches],
    }
    path = output_path
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    return path
