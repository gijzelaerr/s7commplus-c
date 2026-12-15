"""Compare the C blob decompression with the Python s7commplus client's.

    python integration/blob_test.py [--fixtures DIR] [--seed N] build/s7commplus-blob-oracle

Builds zlib streams with s7commplus.blob_decompressor.compress_blob against each of the 19
preset dictionaries, standard zlib streams, and truncated, corrupted and embedded copies
of them, then checks that s7commplus-blob-oracle answers decompress_blob,
find_and_decompress, iter_preset_headers and find_preset_stream as Python does. With
--fixtures (the tests/fixtures directory of an s7commplus checkout) it also feeds it the
EXPLORE replies captured from a CPU 1512SP (block_properties_1512sp_v184.py).

The oracle loads the dictionaries from the installed s7commplus package's zlib_dicts
directory; they are LGPL-3.0 data that this repository does not ship.
"""

from __future__ import annotations

import argparse
import random
import runpy
import subprocess
import sys
import zlib
from pathlib import Path

import s7commplus
from s7commplus.blob_decompressor import (
    compress_blob,
    decompress_blob,
    find_and_decompress,
    find_preset_stream,
    iter_preset_headers,
)
from s7commplus.zlib_dicts import ZLIB_DICT_IDENTITIES, ZLIB_DICTIONARIES

WORDS = ["<Root>", "</Root>", '<Member Name="x" />', "Comment", "Ü", "温度", "🙂", "\n", " ", "DictEntry", "a" * 40]


def texts(rng: random.Random, dictionary: bytes) -> list[str]:
    """Documents that share much with the dictionary, as a PLC's do."""
    out = ["", "x"]
    for _ in range(6):
        start = rng.randrange(len(dictionary))
        piece = dictionary[start : start + rng.randrange(1, 3000)].decode("utf-8", "ignore")
        out.append(piece + "".join(rng.choice(WORDS) for _ in range(rng.randrange(0, 50))))
    out.append("".join(rng.choice(WORDS) for _ in range(5000)))  # long, past one 32 KiB window
    return out


def python_blob(data: bytes, offset: int) -> str:
    try:
        return "ok " + decompress_blob(data, offset=offset).encode("utf-8").hex()
    except (ValueError, zlib.error):
        return "err"


def python_find(data: bytes) -> str:
    try:
        text = find_and_decompress(data)
    except (ValueError, zlib.error):
        return "err"
    return "none" if text is None else "ok " + text.encode("utf-8").hex()


def variants(rng: random.Random, stream: bytes) -> list[tuple[bytes, int]]:
    """The stream whole, cut short, corrupted, with trailing bytes and inside other bytes."""
    out = [(stream, 0), (stream + bytes(rng.randrange(256) for _ in range(9)), 0)]
    for cut in {0, 1, 2, 5, 6, 7, len(stream) // 2, len(stream) - 5, len(stream) - 4, len(stream) - 1}:
        if 0 <= cut < len(stream):
            out.append((stream[:cut], 0))
    for _ in range(4):
        broken = bytearray(stream)
        at = rng.randrange(len(broken))
        broken[at] ^= 1 << rng.randrange(8)
        out.append((bytes(broken), 0))
    prefix = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40)))
    out.append((prefix + stream + prefix, len(prefix)))
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("oracle")
    arguments = parser.parse_args()
    dictionaries = Path(s7commplus.__file__).parent / "zlib_dicts"

    rng = random.Random(arguments.seed)
    blobs: list[tuple[bytes, int]] = []
    replies: list[bytes] = []
    for adler, preset in sorted(ZLIB_DICT_IDENTITIES.items()):
        for text in texts(rng, ZLIB_DICTIONARIES[adler]):
            stream = compress_blob(text, preset)
            blobs.extend(variants(rng, stream))
            replies.append(bytes(rng.randrange(256) for _ in range(rng.randrange(30))) + stream)
    for level in (0, 1, 6, 9):
        for text in ("", "plain", "".join(rng.choice(WORDS) for _ in range(3000))):
            stream = zlib.compress(text.encode("utf-8"), level)
            blobs.extend(variants(rng, stream))
            replies.append(b"\x00\x01" + stream)
    for _ in range(300):
        junk = bytes(rng.randrange(256) for _ in range(rng.randrange(60)))
        blobs.append((b"\x78" + rng.choice(b"\x7d\x01\x5e\x9c\xda").to_bytes(1, "big") + junk, 0))
        replies.append(junk)
    blobs.append((bytes([0x78, 0xDA]) + bytes([0xFF, 0xFE]) + b"\x03\x00", 0))  # not UTF-8
    blobs.append((zlib.compress(b"\xff\xfe"), 0))
    if arguments.fixtures is not None:
        captured = runpy.run_path(str(arguments.fixtures / "block_properties_1512sp_v184.py"))
        for name, value in sorted(captured.items()):
            if isinstance(value, bytes):
                replies.append(value)
                blobs.extend((value, offset) for offset, _ in iter_preset_headers(value))
    kinds = sorted({preset.kind for preset in ZLIB_DICT_IDENTITIES.values()})

    lines: list[str] = []
    expected: list[str] = []
    for data, offset in blobs:
        lines.append(f"blob {offset} {data.hex()}")
        expected.append(python_blob(data, offset))
    for reply in replies:
        lines.append(f"find {reply.hex()}")
        expected.append(python_find(reply))
        lines.append(f"headers {reply.hex()}")
        expected.append(" ".join(f"{offset}:{preset.adler:08x}" for offset, preset in iter_preset_headers(reply)))
        wanted = tuple(rng.sample(kinds, rng.randrange(1, 4)))
        lines.append(f"stream {','.join(kind.replace(' ', '_') for kind in wanted)} {reply.hex()}")
        found = find_preset_stream(reply, wanted)
        expected.append("none" if found is None else str(found))

    result = subprocess.run(
        [arguments.oracle, str(dictionaries)], input="\n".join(lines) + "\n", capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        return 1
    answers = result.stdout.splitlines()
    if len(answers) != len(lines):
        print(f"{len(answers)} answers to {len(lines)} cases", file=sys.stderr)
        return 1
    failures = 0
    for line, want, got in zip(lines, expected, answers):
        if got.startswith("err "):
            got = "err"  # Python's errors carry no status
        if got != want:
            failures += 1
            if failures <= 10:
                print(f"MISMATCH {line[:120]}\n  python {want[:120]}\n  c      {got[:120]}", file=sys.stderr)
    ok = sum(1 for want in expected if want.startswith("ok "))
    print(f"{len(lines)} cases ({ok} decompressed), {failures} mismatches")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
