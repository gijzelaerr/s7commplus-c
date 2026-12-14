"""Write tests/data/session_key_vectors.txt: known answers from the Python s7commplus.

Runs s7commplus's V1 SessionKey code (a port of bonk-dev/HarpoS7, MIT) with os.urandom
replaced by fixed streams, and records its blobs, session keys, primitives and the
request payloads around the SessionKey, so that test_session_key checks the C port
against them without Python. One case per line: a kind, then its fields as hex (the
password as UTF-8 hex). Run with the s7commplus commit in S7COMMPLUS_EMULATOR_PIN; CI
regenerates the file and fails on a difference:

    python integration/session_key_vectors.py [--check]
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from unittest import mock

from s7commplus import _handshake
from s7commplus.v1_session_key import handshake, key_derivation, legitimation
from s7commplus.v1_session_key.keys import KeyFamily, get_public_key
from s7commplus.v1_session_key.real_plc import checksum, curve, fingerprint, present
from s7commplus.v1_session_key.utils import derive_key_id

OUT = Path(__file__).resolve().parent.parent / "tests" / "data" / "session_key_vectors.txt"


def stream(label: str) -> bytes:
    """A deterministic byte stream for a label."""
    out = b""
    counter = 0
    while len(out) < 4096:
        out += hashlib.sha256(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out


class Draws:
    """os.urandom from consecutive slices of a fixed stream, recording each draw."""

    def __init__(self, label: str) -> None:
        self.data = stream(label)
        self.offset = 0
        self.taken: list[bytes] = []

    def __call__(self, n: int) -> bytes:
        chunk = self.data[self.offset : self.offset + n]
        self.offset += n
        self.taken.append(chunk)
        return chunk


def line(kind: str, *fields: bytes | str | int) -> str:
    parts = [kind]
    for field in fields:
        if isinstance(field, bytes):
            parts.append(field.hex())
        elif isinstance(field, int):
            parts.append(f"{field:x}")
        else:
            parts.append(field)
    return " ".join(parts)


def generate() -> str:
    lines: list[str] = []
    for i in range(8):
        s = stream(f"primitive/{i}")
        block = int.from_bytes(s[0:8], "little")
        key = int.from_bytes(s[8:18], "big")
        lines.append(line("present", block.to_bytes(8, "little"), key.to_bytes(10, "big"),
                          present.encrypt(block, key).to_bytes(8, "little")))
        scalar, x = s[20:40], s[40:60]
        out = curve.x_multiply(int.from_bytes(scalar, "little"), int.from_bytes(x, "little"))
        lines.append(line("curve", scalar, x, out.to_bytes(20, "little")))
        a, b = s[60:76], s[76:92]
        product = checksum.multiply(int.from_bytes(a, "little"), int.from_bytes(b, "little"))
        lines.append(line("checksum", a, b, product.to_bytes(16, "little")))
        challenge = s[100:120]
        fp = bytearray(8)
        fingerprint.fingerprint_challenge(fp, challenge)
        lines.append(line("fingerprint", challenge, bytes(fp)))
        key2 = s[120:144]
        lines.append(line("session_key", key2, challenge, key_derivation.derive_session_key(key2, challenge)))
        lines.append(line("key_id", key2, derive_key_id(key2)))
        lines.append(line("legitimation_key", key2, key_derivation.derive_legitimation_challenge_key(key2)))
    # The generator and a point of the twist (x = 5), whose result the original
    # Transform7 gets wrong; the ladder here does not.
    for x in (curve.GENERATOR_X, 5):
        scalar = stream(f"scalar/{x}")[:20]
        out = curve.x_multiply(int.from_bytes(scalar, "little"), x)
        lines.append(line("curve", scalar, x.to_bytes(20, "little"), out.to_bytes(20, "little")))

    cases = [("00:E69E7A996524AFAC", KeyFamily.S7_1500), ("01:A95850575DF7B3DE", KeyFamily.S7_1200)]
    blobs: list[tuple[bytes, bytes]] = []
    for i in range(6):
        name, family = cases[i % 2]
        public_key = get_public_key(name)
        challenge = stream(f"challenge/{i}")[:20]
        draws = Draws(f"blob/{i}")
        with mock.patch("os.urandom", draws):
            blob, session_key = handshake.authenticate_real_plc(challenge, public_key, family)
        key2, key1, iv, blinding, prng2 = draws.taken
        blobs.append((blob, session_key))
        lines.append(line("blob", name, challenge, key1, key2, iv, blinding, prng2, blob, session_key))
        password = ["", "secret", "pässwörd"][i % 3]
        legit_challenge = stream(f"legitimation/{i}")[:20]
        draws = Draws(f"legitimation-draws/{i}")
        with mock.patch("os.urandom", draws):
            answer = legitimation.solve_legitimate_challenge_real_plc(
                legit_challenge, public_key, family, session_key, password
            )
        iv, blinding, prng2 = draws.taken
        lines.append(line("legitimation_blob", name, legit_challenge, session_key, password.encode().hex() or "-",
                          iv, blinding, prng2, answer))

    # The request payloads around the SessionKey, byte for byte as s7commplus sends them.
    version = bytes.fromhex(
        "00170000013a823b00048101823f00151b313b36455337203231352d31414734302d305842302020203b56342e3200"
    )
    for i, (name, family) in enumerate(cases):
        blob, session_key = blobs[i]
        public_key = get_public_key(name)
        security_key = _handshake._encode_security_key_struct(public_key, family, blob, session_key)
        session_id = 0x70000123 + i
        frame = _handshake._build_session_setup_frame(session_id, 2, version, 1, security_key)
        lines.append(line(
            "wire",
            name,
            session_id,
            blob,
            session_key,
            version,
            security_key,
            frame[4 + 14 : -4],  # the payload after the request header, without the frame
            _handshake._build_session_activate_payload(session_id, 3),
            _handshake._build_v1_get_var_substreamed_payload(family, session_id, 303, 4),
            _handshake._build_v1_legitimation_payload(session_id, 5, bytes(range(248)), family),
            _handshake._build_set_variable_payload(session_id, 1830, security_key),
        ))
    return "\n".join(lines) + "\n"


def main() -> None:
    text = generate()
    if "--check" in sys.argv[1:]:
        if OUT.read_text(encoding="utf-8") != text:
            raise SystemExit(f"{OUT} differs from what s7commplus gives; regenerate it")
        print(f"{OUT} matches s7commplus")
        return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
