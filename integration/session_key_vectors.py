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
from s7commplus.v1_session_key.plcsim import authenticator as plcsim_authenticator
from s7commplus.v1_session_key.plcsim import seed as plcsim_seed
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
    lines += plcsim_lines(version)
    return "\n".join(lines) + "\n"


def plcsim_lines(version: bytes) -> list[str]:
    """S7-PLCSIM (key family 03): P-256 products, the 216-byte blob, the 284-byte
    legitimation answer, the SecurityKey struct and the patched ServerSessionVersion."""
    from cryptography.hazmat.primitives.asymmetric import ec

    lines: list[str] = []
    order = plcsim_seed.ORDER
    names = ["03:09013727CCBFBF3C", "03:5A9B6B015F48D284", "03:E90B455D3CC46013"]
    for i in range(6):
        s = stream(f"p256/{i}")
        scalar = int.from_bytes(s[0:32], "big") % (order - 1) + 1
        if i == 5:
            scalar = order - 1  # the largest valid scalar
        point = ec.derive_private_key(scalar, ec.SECP256R1()).public_key().public_numbers()
        generator_product = point.x.to_bytes(32, "big") + point.y.to_bytes(32, "big")
        lines.append(line("p256", scalar.to_bytes(32, "big"), "-", generator_product))
        peer = get_public_key(names[i % 3])
        x, y = int.from_bytes(peer[:32], "big"), int.from_bytes(peer[32:], "big")
        numbers = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())
        shared = ec.derive_private_key(scalar, ec.SECP256R1()).exchange(ec.ECDH(), numbers.public_key())
        lines.append(line("p256_x", scalar.to_bytes(32, "big"), peer, shared))
    for i in range(6):
        name = names[i % 3]
        public_key = get_public_key(name)
        challenge = stream(f"plcsim-challenge/{i}")[:20]
        s = stream(f"plcsim-blob/{i}")
        key1, key2, iv = s[0:24], s[24:48], s[48:64]
        scalar = (int.from_bytes(s[64:96], "big") % (order - 1) + 1).to_bytes(32, "big")
        blob, session_key = plcsim_authenticator.authenticate(
            challenge, public_key, key1=key1, key2=key2, iv=iv, scalar=int.from_bytes(scalar, "big")
        )
        lines.append(line("plcsim_blob", name, challenge, key1, key2, iv, scalar, blob, session_key))
        password = ["", "secret", "pässwörd"][i % 3]
        legit_challenge = stream(f"plcsim-legitimation/{i}")[:20]
        s = stream(f"plcsim-legitimation-draws/{i}")
        legit_iv = s[0:16]
        legit_scalar = (int.from_bytes(s[16:48], "big") % (order - 1) + 1).to_bytes(32, "big")
        symmetric_key = key_derivation.derive_legitimation_challenge_key(session_key)
        challenge_key = key_derivation.derive_challenge_encryption_key(symmetric_key)
        seed = plcsim_seed.encrypt_seed(public_key, challenge_key, int.from_bytes(legit_scalar, "big"))
        answer = legitimation.solve_legitimate_challenge_plcsim(
            legit_challenge, public_key, session_key, password, seed=seed, iv=legit_iv
        )
        lines.append(line("plcsim_legitimation_blob", name, legit_challenge, session_key,
                          password.encode().hex() or "-", legit_iv, legit_scalar, answer))
        security_key = _handshake._encode_security_key_struct(public_key, KeyFamily.PLCSIM, blob, session_key)
        lines.append(line("plcsim_security_key", name, blob, session_key, security_key))
    # The echo of a ServerSessionVersion: an S7-1500 one, and one with all four elements.
    full = bytes.fromhex("00170000013a") + b"".join(
        _vlq(key) + bytes([0x00, 0x04]) + _vlq(value) for key, value in ((315, 64), (316, 128), (317, 5), (318, 6))
    ) + bytes.fromhex("823f00150341424300")
    for raw in (version, full, full[:-4], b"\x00\x04\x01"):
        lines.append(line("plcsim_version", raw or "-", _handshake._patch_plcsim_server_session_version(raw) or "-"))
    return lines


def _vlq(value: int) -> bytes:
    from s7commplus.vlq import encode_uint32_vlq

    return encode_uint32_vlq(value)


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
