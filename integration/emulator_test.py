"""Run s7commplus-cli against the Python s7commplus emulator.

    python integration/emulator_test.py [--fixtures DIR] build/s7commplus-cli [build/s7commplus-example-cpp]

Needs the s7commplus package (the emulator) and, for the TLS cases, cryptography; a CLI
built without TLS skips them. Each case starts its own emulator on a free port.

The browse case compares the CLI's tag list with the Python client's browse() on the same
emulator. With --fixtures (the tests/fixtures directory of an s7commplus checkout) it also
serves the type information captured from an S7-1500 (s7_1500_db_alltypes_std.py).

The subscription case drives one CLI session (`session`, commands on standard input) while
it changes the emulator's data, as s7commplus tests/test_emulator_subscriptions.py does
with the Python client.

The SessionKey case runs V1 SessionKey sessions (S7-1200/1500 without TLS) with a key of
family 01 and of family 00, whole and in 8-byte fragments (the emulator then chains the
fragments' HMACs), with the V1 password legitimation, a renewal and a PLC that names only
its key family. The emulator cannot open the blob, so it holds the session key derived
from a fixed key2 and challenge, and the CLI is given that key2 (--test-key2), as
s7commplus-lean integration/sessionkey_emulator.py does.
"""

from __future__ import annotations

import datetime
import importlib.util
import ipaddress
import os
import queue
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from typing import Any
from pathlib import Path

import program_checks
from s7commplus import Client, Server, StoredTrace
from s7commplus.protocol import AccessLevel, DataType, FunctionCode, Ids, ProtocolVersion
from s7commplus.v1_session_key.key_derivation import derive_session_key
from s7commplus.vlq import decode_uint32_vlq, encode_uint32_vlq, encode_uint64_vlq

CLI = ""
EXAMPLE = ""
FIXTURES: Path | None = None
TIMEOUT = 30


def run(
    port: int,
    *args: str,
    tls: list[str] | None = None,
    expect: int = 0,
    password: str | None = None,
    stdin: str = "",
) -> list[str]:
    command = [CLI, *(tls or []), "127.0.0.1", str(port), *args]
    env = {key: value for key, value in os.environ.items() if key != "S7COMMPLUS_PASSWORD"}
    if password is not None:
        env["S7COMMPLUS_PASSWORD"] = password
    result = subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT, env=env, input=stdin)
    if result.returncode != expect:
        raise AssertionError(
            f"{' '.join(command)} exited {result.returncode}, expected {expect}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    return result.stdout.split()


def run_example(port: int, *extra: str) -> None:
    """The C++ example writes DB2, reads it back and reads the identification through the C++ wrapper."""
    result = subprocess.run([EXAMPLE, "127.0.0.1", str(port), *extra], capture_output=True, text=True, timeout=TIMEOUT)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DB1.0: 00 01" in result.stdout, result.stdout
    assert "CPU 6ES7 215-1AG40-0XB0, firmware V4.2.0, RUN" in result.stdout, result.stdout


def make_server(version: int = ProtocolVersion.V1, **options: Any) -> Server:
    server = Server(protocol_version=version, **options)
    server.register_raw_db(1, bytearray(range(64)))
    server.register_raw_db(2, bytearray(256))
    server.register_raw_db(3, bytearray(b"\xaa" * 16), read_only=True)
    server.register_db(
        5,
        {"temperature": ("Real", 0), "count": ("DInt", 4), "running": ("Bool", 8)},
        size=16,
    )
    return server


def check_reads_and_writes(port: int, server: Server, tls: list[str] | None = None, version: int = 1) -> None:
    info = run(port, "info", tls=tls)
    assert info[0:2] == ["protocol", f"V{version}"], info
    assert info[4:6] == ["tls", "yes" if tls and "--tls" in tls else "no"], info

    assert run(port, "read", "1", "0", "8", tls=tls) == ["0001020304050607"]
    assert run(port, "read", "1", "60", "4", tls=tls) == ["3c3d3e3f"]

    run(port, "write", "2", "10", "deadbeef", tls=tls)
    assert bytes(server.get_db(2).data[10:14]) == b"\xde\xad\xbe\xef"
    assert run(port, "read", "2", "8", "8", tls=tls) == ["0000deadbeef0000"]

    # Several items in one request, and split over several by the item limit.
    for limits in ([], ["--max-items", "2"], ["--max-bytes", "120"]):
        out = run(port, "read-multi", "1:0:2", "2:10:4", "1:62:2", tls=(tls or []) + limits)
        assert out == ["0001", "deadbeef", "3e3f"], (limits, out)
        out = run(port, "write-multi", "2:0:0102", "2:100:ff", "2:200:a1a2a3", tls=(tls or []) + limits)
        assert out == ["ok", "ok", "ok"], out
        assert bytes(server.get_db(2).data[0:2]) == b"\x01\x02"
        assert server.get_db(2).data[100] == 0xFF
        assert bytes(server.get_db(2).data[200:203]) == b"\xa1\xa2\xa3"

    # A missing DB is an item error; the other items are still read and written.
    out = run(port, "read-multi", "1:0:1", "99:0:1", tls=tls)
    assert out[0] == "00" and out[1] == "error", out
    out = run(port, "write-multi", "3:0:01", "2:50:07", tls=tls)
    assert out[0] == "error" and out[-1] == "ok", out
    assert server.get_db(2).data[50] == 7 and server.get_db(3).data[0] == 0xAA
    run(port, "read", "99", "0", "1", tls=tls, expect=1)

    # A number too high for a data block or an offset is refused, not cut to another one: 65537 would be DB1.
    before = bytes(server.get_db(1).data)
    for db, start in (("65537", "0"), ("1", "4294967296")):
        run(port, "read", db, start, "1", tls=tls, expect=2)
        run(port, "write", db, start, "ee", tls=tls, expect=2)
        run(port, "read-multi", "1:0:1", f"{db}:{start}:1", tls=tls, expect=2)
        run(port, "write-multi", f"{db}:{start}:ee", tls=tls, expect=2)
    assert bytes(server.get_db(1).data) == before

    # A PLC that answers with fewer bytes than asked for: the read fails instead of returning them.
    db = server.get_db(2)
    whole = db.read
    db.read = lambda offset, size: whole(offset, size)[:-1]
    try:
        run(port, "read", "2", "8", "8", tls=tls, expect=1)
        run(port, "read-multi", "1:0:2", "2:10:4", tls=tls, expect=1)
    finally:
        del db.read

    # Symbolic access to DB5: the emulator numbers the variables from LID 9 in order.
    run(port, "write-symbolic", "0x8A0E0005", "10", "8", "-123456", tls=tls)
    assert int.from_bytes(server.get_db(5).data[4:8], "big", signed=True) == -123456
    assert run(port, "read-symbolic", "0x8A0E0005", "10", tls=tls) == [(-123456 & 0xFFFFFFFF).to_bytes(4, "big").hex()]

    # EXPLORE of the program tree answers with return value 0 and the objects.
    out = run(port, "explore", "0", tls=tls)
    assert out and out[0].startswith("00"), out


def certificates(directory: Path) -> tuple[str, str, str]:
    """A self-signed certificate for 127.0.0.1, its key, and the certificate's SHA-256."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "plc.pem"
    key_path = directory / "plc.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(cert_path), str(key_path), certificate.fingerprint(hashes.SHA256()).hex(":")


def case_v1() -> None:
    server = make_server()
    server.start(host="127.0.0.1", port=0)
    try:
        check_reads_and_writes(server.port, server)
        check_cpu(server.port, server)
        check_session_info(server.port, "- - - -", "- -")
        if EXAMPLE:
            run_example(server.port)
        # TLS against a plain V1 emulator fails cleanly.
        run(server.port, "info", tls=["--insecure", "--timeout", "2000"], expect=1)
    finally:
        server.stop()


def refusal(sequence: int) -> bytes:
    """A read that the PLC refused as a whole."""
    return bytes.fromhex(f"0300001d02f0807201000e320000054c0000{sequence:04x}001100000072010000")


def play_back(steps: list[tuple[int, bytes]], *command: str, flags: list[str] | None = None) -> list[str]:
    """The CLI's output against a server that plays back replies: each step is how many requests must have come, and what
    is answered then."""
    setup = [
        "0300000e09d00001000100c0010a",
        "0300004002f0807201003132000004ca00000000000002018780808001a100000001000000a38231000401a38232000201"
        "a38232000401a20000000072010000",
        "0300001c02f0807201000d3200000542000000010000000072010000",
        "0300001f02f080720100103200000586000000020000001002000072010000",
    ]
    errors: list[str] = []

    def play() -> None:
        connection, _ = listener.accept()
        with connection, connection.makefile("rb") as stream:

            def requests(count: int) -> None:
                for _ in range(count):
                    header = stream.read(4)
                    stream.read(int.from_bytes(header[2:4], "big") - 4)

            for reply in setup:
                requests(1)
                connection.sendall(bytes.fromhex(reply))
            for count, replies in steps:
                requests(count)
                if select.select([connection], [], [], 0.1)[0]:
                    errors.append("a request came before the reply it must wait for")
                connection.sendall(replies)
            stream.read()  # until the client leaves

    with socket.create_server(("127.0.0.1", 0)) as listener:
        server = threading.Thread(target=play, daemon=True)
        server.start()
        out = run(listener.getsockname()[1], *command, tls=flags)
        server.join(10)
    assert not errors, (errors, out)
    return out


def case_parallel_reads() -> None:
    """Several requests of one read are on their way at once."""

    def value(sequence: int, data: str) -> bytes:
        return bytes.fromhex(f"0300002602f08072010017320000054c0000{sequence:04x}00000100140004{data}00000072010000")

    in_order = [(2, value(3, "0a000000")), (1, value(4, "0b000000") + value(5, "0c000000"))]
    refused = [(2, refusal(3)), (1, value(4, "0b000000") + value(5, "0c000000"))]
    limits = ["--max-items", "1", "--max-parallel", "2"]
    for steps, expected in (
        (in_order, ["0a000000", "0b000000", "0c000000"]),
        (refused, ["error", "0b000000", "0c000000"]),
    ):
        out = play_back(steps, "read-multi", "1:0:4", "1:4:4", "1:8:4", flags=limits)
        assert [line for line in out if not line.startswith("0x")] == expected, out


def case_browse_requests() -> None:
    """A browse asks for the type info of all data blocks at once, and for each alone when the PLC refuses that."""
    blocks = bytes.fromhex(
        "0300008602f0807201007732000004bb000000030000a10000000393580000a381690015140050004c004300500072006f006700720061"
        "006da18a0e0001940e0000a38169001506004400420031a39359000401a30200048800a2a18a0e0002940e0000a3816900150600440042"
        "0032a39359000402a30200048800a2a20000000072010000"
    )
    # DB2 is refused, as a data block in load memory only is
    both = bytes.fromhex("0300002602f08072010017320000054c00000004000001001292000001000211000072010000")
    only_db1 = bytes.fromhex("0300002402f08072010015320000054c0000000500000100129200000100000072010000")

    def types(sequence: int) -> bytes:
        return bytes.fromhex(
            f"030000c002f080720100b132000004bb0000{sequence:04x}"
            "0000a10000021984163000a38169001500a192000001837f2000a38169001500a38308000c80000003a38314000400a3841100058c"
            "a1cea58fb7f48000a38b5e000404a38b5f000801a384630017000006068c070004048c080004008c0900040400a3831a00058ca1ce"
            "a58fb7f48000a3831c000b0001a3831d000400ab0014020000800900000000000000078ac008000000000000ac00070576616c7565"
            "000000a2a20000000072010000"
        )

    at_once = [(1, blocks), (1, both), (1, types(5))]
    one_by_one = [(1, blocks), (1, refusal(4)), (1, only_db1), (1, refusal(6)), (1, types(7))]
    for steps in (at_once, one_by_one):
        out = play_back(steps, "browse")
        assert [field for field in out if field.startswith("DB")] == ["DB1.value"], out


def check_session_info(port: int, device: str, oms: str, tls: list[str] | None = None) -> None:
    """The device string's fields and the session attributes. The emulator sends no Role (299)
    and its per-connection session id as Roles (305), so only the latter's presence is checked."""
    assert run(port, "device", tls=tls) == device.split(), run(port, "device", tls=tls)
    info = run(port, "session-info", tls=tls)
    assert info[:3] == ["oms", *oms.split()], info
    assert info[3:5] == ["role", "-"] and info[5] == "roles" and info[6].startswith("0x"), info
    assert info[7:] == ["secured", "no"], info


def python_identification(port: int, tls: bool = False, ca: str | None = None) -> dict[str, str]:
    """The identification as the Python client reads it, in the CLI's field names."""
    with Client() as client:
        if tls:
            client.connect("127.0.0.1", port=port, use_tls=True, tls_ca=ca)
        else:
            client.connect("127.0.0.1", port=port)
        identification = client.read_identification()
    fields = {
        "order-number": identification.order_number,
        "serial-number": identification.serial_number,
        "hardware-revision": identification.hardware_revision,
        "firmware": identification.firmware,
        "plant-designation": identification.plant_designation,
        "location": identification.location,
        "installation-date": identification.installation_date,
        "additional-information": identification.additional_information,
        "module-name": identification.module_name,
    }
    return {name: "-" if value is None else str(value) for name, value in fields.items()}


def cli_identification(port: int, tls: list[str] | None = None) -> dict[str, str]:
    command = [CLI, *(tls or []), "127.0.0.1", str(port), "identification"]
    result = subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT, encoding="utf-8")
    assert result.returncode == 0, result.stderr
    return dict(line.split("\t", 1) for line in result.stdout.splitlines())


def check_cpu(port: int, server: Server, tls: list[str] | None = None, python_tls: str | None = None) -> None:
    """Operating state, clock and identification, against the emulator's state and the Python client."""
    from s7commplus.server import CPUState

    assert run(port, "cpu-state", tls=tls) == ["RUN"]
    assert run(port, "set-state", "STOP", "5000", tls=tls) == ["ok"]
    assert server.cpu_state == CPUState.STOP
    assert run(port, "cpu-state", tls=tls) == ["STOP"]
    assert run(port, "set-state", "RUN", tls=tls) == ["ok"]
    assert server.cpu_state == CPUState.RUN
    run(port, "set-state", "PAUSE", tls=tls, expect=2)

    assert run(port, "time", tls=tls) == [str(server.plc_time_ns)]
    assert run(port, "set-time", "1800000000123456789", tls=tls) == ["ok"]
    assert server.plc_time_ns == 1800000000123456789
    plain = not tls  # the Python client can join plain V1 and TLS sessions here, not the test-key2 ones
    if plain:
        with Client() as client:
            client.connect("127.0.0.1", port=port)
            assert client.get_plc_time() == datetime.datetime(2027, 1, 15, 8, 0, 0, 123456, tzinfo=datetime.timezone.utc)

    got = cli_identification(port, tls)
    if plain or python_tls is not None:
        expected = python_identification(port, tls=python_tls is not None, ca=python_tls)
        assert got == expected, (got, expected)
    assert got["firmware"] == "V4.2.0" and got["module-name"] == "PLC_1", got
    # A protected PLC refuses some reads before a login: those fields are "-".
    server.refused_reads = {4063, 233}  # I&M1 and the module name
    try:
        got = cli_identification(port, tls)
        assert got["plant-designation"] == "-" and got["location"] == "-" and got["module-name"] == "-", got
        assert got["order-number"] == "6ES7 215-1AG40-0XB0" and got["installation-date"] == "2026-01-01 00:00", got
    finally:
        server.refused_reads = set()


def tls_available() -> bool:
    result = subprocess.run([CLI, "--tls", "127.0.0.1", "1", "info"], capture_output=True, text=True, timeout=TIMEOUT)
    return "no TLS" not in result.stderr


def case_v2_tls() -> None:
    with tempfile.TemporaryDirectory() as directory:
        cert, key, fingerprint = certificates(Path(directory))
        server = make_server(ProtocolVersion.V2)
        server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert, tls_key=key)
        try:
            check_reads_and_writes(server.port, server, tls=["--tls", "--pin", fingerprint], version=2)
            check_cpu(server.port, server, tls=["--tls", "--pin", fingerprint], python_tls=cert)
            if EXAMPLE:
                run_example(server.port, fingerprint)
            # Verified against the CA and the host name, and pinned.
            assert run(server.port, "read", "1", "0", "2", tls=["--tls", "--ca", cert]) == ["0001"]
            assert run(server.port, "read", "1", "0", "2", tls=["--tls", "--pin", fingerprint]) == ["0001"]
            run(server.port, "info", tls=["--tls", "--pin", "00" * 32], expect=1)
            # Without a CA or a pin it connects only when told to accept any certificate.
            refused = subprocess.run([CLI, "--tls", "127.0.0.1", str(server.port), "info"], capture_output=True, text=True, timeout=TIMEOUT)
            assert refused.returncode == 1 and "tls_allow_untrusted" in refused.stderr, refused.stderr
            accepted = subprocess.run([CLI, "--insecure", "127.0.0.1", str(server.port), "info"], capture_output=True, text=True, timeout=TIMEOUT)
            assert accepted.returncode == 0, accepted.stderr
            assert "warning: --insecure" in accepted.stderr and fingerprint.replace(":", "") in accepted.stderr, accepted.stderr
            run(server.port, "info", tls=["--insecure", "--pin", "00" * 32], expect=1)
            # A V2 PLC refuses a session without TLS.
            run(server.port, "info", expect=1)
        finally:
            server.stop()


def case_legitimation() -> None:
    """Password legitimation against an emulator that starts each session at HMI access (3)."""
    with tempfile.TemporaryDirectory() as directory:
        cert, key, fingerprint = certificates(Path(directory))
        tls = ["--tls", "--pin", fingerprint]
        for device, username in [
            ("1;6ES7 512-1DK01-0AB0 ;V2.9", ""),  # legacy: SHA-1 XOR
            ("1;6ES7 512-1DK01-0AB0 ;V3.1", ""),  # new, with the access-level password
            ("1;6ES7 512-1DK01-0AB0 ;V3.1", "admin"),  # new, a UMAC user
        ]:
            server = Server(
                protocol_version=ProtocolVersion.V2,
                device_string=device,
                protection_level=3,
                password="s3cret",
                username=username,
                legitimated_level=1,
            )
            server.register_raw_db(1, bytearray(range(16)))
            server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert, tls_key=key)
            try:
                port = server.port
                user = ["--user", username] if username else []
                info = run(port, "info", tls=tls)
                assert info[-4:-2] == ["protection", "3"], info
                info = run(port, "info", tls=tls + user, password="s3cret")
                assert info[-4:-2] == ["protection", "1"], (device, info)
                assert run(port, "read", "1", "0", "2", tls=tls + user, password="s3cret") == ["0001"]
                # A wrong password fails the connect.
                run(port, "info", tls=tls + user, password="wrong", expect=1)
                # Attempts on one session: the new exchange's key rolls with each one.
                out = run(port, "authenticate", *([username] if username else []), tls=tls, stdin="wrong\nalso wrong\ns3cret\n")
                assert out == ["refused", "refused", "ok", "1"], (device, out)
                if not username:
                    # The legacy exchange has no user name.
                    if "V2.9" in device:
                        run(port, "authenticate", "someone", tls=tls, stdin="s3cret\n", expect=1)
            finally:
                server.stop()
        # Firmware without legitimation: a password cannot be used.
        server = Server(
            protocol_version=ProtocolVersion.V2,
            device_string="1;6ES7 512-1DK01-0AB0 ;V2.8",
            protection_level=3,
            password="s3cret",
        )
        server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert, tls_key=key)
        try:
            run(server.port, "info", tls=tls, password="s3cret", expect=1)
        finally:
            server.stop()


def python_browse(port: int) -> list[str]:
    """The Python client's browse(), in the CLI's tab-separated format."""
    client = Client()
    client.connect("127.0.0.1", port=port)
    try:
        lines = []
        for v in client.browse():
            dimensions = ",".join(f"{lower}:{count}" for lower, count in v["array_dimensions"])
            fields = [
                v["name"], v["access_sequence"], v["data_type"], v["opt_address"], v["opt_bitoffset"],
                v["nonopt_address"], v["nonopt_bitoffset"], v["symbol_crc"], v["string_length"], dimensions,
            ]
            lines.append("\t".join(str(field) for field in fields))
        return lines
    finally:
        client.disconnect()


def compare_browse(port: int) -> int:
    result = subprocess.run([CLI, "127.0.0.1", str(port), "browse"], capture_output=True, text=True, timeout=TIMEOUT)
    assert result.returncode == 0, result.stderr
    ours = result.stdout.splitlines()
    theirs = python_browse(port)
    if ours != theirs:
        for index, (a, b) in enumerate(zip(ours, theirs)):
            if a != b:
                raise AssertionError(f"browse differs at line {index}:\n  C:      {a}\n  Python: {b}")
        raise AssertionError(f"browse lists {len(ours)} tags, Python {len(theirs)}")
    return len(ours)


def case_browse() -> None:
    server = make_server()
    server.register_db(
        6,
        {
            "speed": ("LReal", 0), "flag": ("Bool", 8, 5), "name": ("String", 10), "wide": ("WString", 266),
            "small": ("USInt", 778), "word": ("Word", 780), "big": ("ULInt", 782),
        },
        size=800,
    )
    server.start(host="127.0.0.1", port=0)
    try:
        port = server.port
        objects = [line.split("\t") for line in subprocess.run(
            [CLI, "127.0.0.1", str(port), "objects"], capture_output=True, text=True, timeout=TIMEOUT, check=True
        ).stdout.splitlines()]
        assert ["8a0e0001", "2574", "1", "DB1"] in objects, objects
        assert any(o[3] == "PLCProgram" for o in objects), objects
        blocks = [line.split("\t")[3] for line in subprocess.run(
            [CLI, "127.0.0.1", str(port), "datablocks"], capture_output=True, text=True, timeout=TIMEOUT, check=True
        ).stdout.splitlines()]
        assert blocks == ["DB1", "DB2", "DB3", "DB5", "DB6"], blocks
        assert compare_browse(port) == 10
    finally:
        server.stop()
    if FIXTURES is None:
        print("skipping the captured type information: no --fixtures")
        return
    # DB_AllTypes_Std of an S7-1500 FW V2.9: arrays of Bool, Int, Strings and structs.
    spec = importlib.util.spec_from_file_location("alltypes", FIXTURES / "s7_1500_db_alltypes_std.py")
    assert spec is not None and spec.loader is not None
    alltypes = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(alltypes)
    server = Server()
    data = bytearray(alltypes.RAW_OFFSET) + bytearray(alltypes.RAW)
    server.register_symbolic_db(41, data, 0x92000029, alltypes.EXPLORE_TYPE_INFO, {})
    server.start(host="127.0.0.1", port=0)
    try:
        assert compare_browse(server.port) > 50
    finally:
        server.stop()


def case_tags() -> None:
    """Reads and writes by name: raw bytes against the Python client, typed values both ways."""
    server = make_server()
    server.register_db(
        7,
        {
            "speed": ("LReal", 0), "flag": ("Bool", 8, 5), "name": ("String", 10), "wide": ("WString", 266),
            "small": ("USInt", 778), "word": ("Word", 780), "big": ("ULInt", 782), "count": ("Int", 790),
            "total": ("DInt", 792), "ratio": ("Real", 796), "neg": ("SInt", 800), "letter": ("Char", 801),
            # A DTL, as the tag list gives one: its eight members.
            "when.YEAR": ("UInt", 804), "when.MONTH": ("USInt", 806), "when.DAY": ("USInt", 807),
            "when.WEEKDAY": ("USInt", 808), "when.HOUR": ("USInt", 809), "when.MINUTE": ("USInt", 810),
            "when.SECOND": ("USInt", 811), "when.NANOSECOND": ("UDInt", 812),
        },
        size=820,
    )
    server.start(host="127.0.0.1", port=0)
    port = server.port
    names = ["DB7.speed", "DB7.flag", "DB7.name", "DB7.wide", "DB7.small", "DB7.word", "DB7.big", "DB7.count",
             "DB7.total", "DB7.ratio", "DB7.neg", "DB7.letter"]
    try:
        writes = [
            ("DB7.speed", "-2.25", "-2.25"), ("DB7.flag", "true", "true"), ("DB7.name", "h\u00e9llo", "h\u00e9llo"),
            ("DB7.wide", "h\u20ac\U0001F600", "h\u20ac\U0001F600"), ("DB7.small", "200", "200"),
            ("DB7.word", "0x1234", "4660"), ("DB7.big", "18446744073709551615", "18446744073709551615"),
            ("DB7.count", "-1234", "-1234"), ("DB7.total", "-2000000000", "-2000000000"), ("DB7.ratio", "1.5", "1.5"),
            ("DB7.neg", "-5", "-5"), ("DB7.letter", "A", "U+0041"),
        ]
        session = Session(port)
        try:
            for name, text, _ in writes:
                assert session.send(f"write-value {name} {text}") == ["ok"], name
            for name, _, shown in writes:
                assert session.send(f"read-value {name}") == [shown], name
            # Raw bytes by name match the Python client's.
            raws = {name: session.send(f"read-tag {name}")[0] for name in names}
            # Out of range or of the wrong kind: refused before anything is sent.
            for name, text in (("DB7.small", "256"), ("DB7.neg", "-129"), ("DB7.flag", "yes"), ("DB7.name", "x" * 255)):
                reply = session.send(f"write-value {name} {text}")
                assert reply and reply[0].startswith("error"), (name, reply)
            assert session.send("read-tag DB7.nothing")[0].startswith("error")
            assert session.send("write-tag DB7.count ff38") == ["ok"]
            assert session.send("read-value DB7.count") == ["-200"]
            # A DTL by name, all nine fraction digits; the Python client reads microseconds.
            assert session.send("write-value DB7.when 2026-11-06T12:34:56.123456789") == ["ok"]
            assert session.send("read-value DB7.when") == ["2026-11-06T12:34:56.123456789"]
            assert session.send("read-value DB7.when.WEEKDAY") == ["6"]  # a Friday, 1 = Sunday
            for text in ("1969-12-31T23:59:59", "2026-02-30T00:00:00"):
                reply = session.send(f"write-value DB7.when {text}")
                assert reply and reply[0].startswith("error"), (text, reply)
        finally:
            session.close()
        with Client() as client:
            client.connect("127.0.0.1", port=port)
            for name in names:
                expected = client.read_tag(name).hex()
                if name == "DB7.count":
                    continue
                assert raws[name] == expected, (name, raws[name], expected)
            assert client.read_value("DB7.count") == -200
            assert client.read_value("DB7.name") == "h\u00e9llo"
            assert client.read_value("DB7.when") == datetime.datetime(2026, 11, 6, 12, 34, 56, 123456)
            client.write_value("DB7.when", datetime.datetime(2000, 2, 29, 1, 2, 3, 4))
        session = Session(port)
        try:
            assert session.send("read-value DB7.when") == ["2000-02-29T01:02:03.000004000"]
        finally:
            session.close()
    finally:
        server.stop()


class Session:
    """One `s7commplus-cli ... session`: a command per line, its output lines back."""

    def __init__(self, port: int, tls: list[str] | None = None) -> None:
        command = [CLI, *(tls or []), "127.0.0.1", str(port), "session"]
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
            encoding="utf-8",
        )
        self.lines: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.lines.put(line.rstrip("\n"))

    def send(self, line: str, answers: int = 1) -> list[str]:
        assert self.process.stdin is not None
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        try:
            return [self.lines.get(timeout=TIMEOUT) for _ in range(answers)]
        except queue.Empty:
            raise AssertionError(f"no answer to {line!r}") from None

    def close(self) -> str:
        assert self.process.stdin is not None
        self.process.stdin.close()
        _, errors = self.process.communicate(timeout=TIMEOUT)
        assert self.process.returncode == 0, errors
        return errors


def notification(line: str) -> tuple[int, int, dict[int, str], dict[int, int]]:
    """(credit tick, sequence, values, errors) of a `receive` line."""
    _, tick, sequence, _, _, values, errors = line.split(":")
    parse = lambda text: dict(item.split("=") for item in text.split(",")) if text else {}  # noqa: E731
    return (
        int(tick),
        int(sequence),
        {int(k): v for k, v in parse(values).items()},
        {int(k): int(v) for k, v in parse(errors).items()},
    )


def check_subscriptions(port: int, db: object, tls: list[str] | None = None) -> None:
    write = getattr(db, "write")
    write(0, bytes(16))
    session = Session(port, tls)
    try:
        count = "8A0E0001.2=7"  # DB1.Count, an Int at byte 0
        blob = "8A0E0001.3.4.2"  # bytes 4..5 of DB1 as a ClassicBlob range
        subscription = session.send(f"subscribe --cycle 20 {count} {blob}")[0]
        assert subscription.isdigit(), subscription
        # Two callbacks; one is removed after the first notification.
        assert session.send(f"callback {subscription}") == ["ok"] and session.send(f"callback {subscription}") == ["ok"]
        assert session.send("callback 12345") == ["error 1"]
        tick, sequence, values, errors = notification(session.send(f"receive {subscription} 3000")[0])
        assert session.send("callbacks") == [f"{subscription}:1 {subscription}:1"]
        assert session.send(f"uncallback {subscription}") == ["ok"]
        assert (sequence, values, errors) == (1, {7: "0000", 2: "0000"}, {}), (sequence, values)
        # Only the item that changed is sent.
        write(0, struct.pack(">h", -2))
        _, sequence, values, _ = notification(session.send(f"receive {subscription} 3000")[0])
        assert (sequence, values) == (2, {7: "fffe"}), (sequence, values)
        # Past the credit limit of 10 the client grants more credit, without a reply.
        for value in range(12):
            write(4, bytes([0x10, value]))
            tick, _, values, _ = notification(session.send(f"receive {subscription} 3000")[0])
            assert values == {2: f"10{value:02x}"}, values
        assert tick == 14, tick
        assert session.send("read 1 0 2") == ["fffe"]  # the session still answers
        assert session.send(f"diagnostics {subscription}") == ["queued 0 dropped 0 missed 0"]
        assert session.send("callbacks") == [f"{subscription}:1 {subscription}:14"]
        assert session.send(f"unsubscribe {subscription}") == ["ok"]
        write(0, b"\x00\x07")
        assert session.send("receive 0 300", 2) == ["timeout", "error 1"]
        # The container stays: a new subscription starts with the current values.
        second = session.send(f"subscribe --cycle 20 {count}")[0]
        assert notification(session.send(f"receive {second} 3000")[0])[2] == {7: "0007"}
        # An item the emulator cannot serve (DB9 does not exist) comes as an error.
        third = session.send(f"subscribe --cycle 20 {count} 8A0E0009.2")[0]
        _, _, values, errors = notification(session.send(f"receive {third} 3000")[0])
        assert values == {7: "0007"} and errors == {2: 0x13}, (values, errors)
        # The emulator refuses alarm subscriptions; data subscriptions keep working.
        assert session.send("alarm-subscribe") == ["error 1"]
        write(0, b"\x00\x08")
        assert notification(session.send(f"receive {second} 3000")[0])[2] == {7: "0008"}
        # The emulator's alarm subsystem has no active alarm.
        assert session.send("alarms") == ["0"]
    finally:
        errors = session.close()
    assert "Alarm subscription failed" in errors, errors


def case_subscriptions() -> None:
    server = Server()
    db = server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
    server.start(host="127.0.0.1", port=0)
    try:
        check_subscriptions(server.port, db)
    finally:
        server.stop()
    if not tls_available():
        return
    # V2 over TLS: requests and the credit SetVariable carry IntegrityIds.
    with tempfile.TemporaryDirectory() as directory:
        cert, key, fingerprint = certificates(Path(directory))
        server = Server(protocol_version=ProtocolVersion.V2)
        db = server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
        server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert, tls_key=key)
        try:
            check_subscriptions(server.port, db, tls=["--tls", "--pin", fingerprint])
        finally:
            server.stop()


def check_reconnect(port: int, flags: list[str] | None = None) -> None:
    """Auto-reconnect against a server that resets the connection after every GetMultiVariables
    reply, as S7-1200 V4.1 does after a symbolic read. DB1 holds bytes 0..63."""
    session = Session(port, ["--auto-reconnect", *(flags or [])])
    try:
        assert session.send("read 1 0 2") == ["0001"]
        # The session is gone: the read reconnects and runs again, once.
        assert session.send("read 1 2 2") == ["0203"]
        # Within a second of that reconnect, auto-reconnect does not try again.
        assert session.send("read 1 0 1") == ["error 1"]
        time.sleep(1.1)
        # A write is never retried: it may have been applied.
        assert session.send("write 2 0 0102") == ["error 1"]
        assert session.send("read 1 4 1") == ["04"]
        assert session.send("reconnect") == ["generation 3"]
        assert session.send("read 1 5 1") == ["05"]
    finally:
        session.close()


def check_resubscribe(port: int, db: object, flags: list[str] | None = None) -> None:
    """Subscriptions across a reset session. Symbolic DB1 holds an Int at 0; raw DB2 is readable."""
    write = getattr(db, "write")
    write(0, b"\x00\x05")
    session = Session(port, ["--auto-reconnect", *(flags or [])])
    try:
        first = session.send("subscribe --cycle 20 8A0E0001.2=7")[0]
        assert session.send(f"callback {first}") == ["ok"]
        assert notification(session.send(f"receive {first} 3000")[0])[2] == {7: "0005"}
        assert session.send("callbacks") == [f"{first}:1"]
        assert session.send("read 2 0 2") == ["0000"]  # then the reset
        # A subscription depends on the session: auto-reconnect stands down.
        assert session.send("read 2 0 2") == ["error 1"]
        assert session.send("lost") == [f"1 {first}"]
        assert session.send("reconnect") == ["generation 1"]
        write(0, b"\x00\x06")
        restored = session.send("resubscribe")[0].split()
        assert restored[0] == "1" and restored[1].startswith(f"{first}="), restored
        second = restored[1].split("=")[1]
        assert session.send("lost") == ["0"]
        # The restored subscription starts with the current value, and keeps its callback.
        assert notification(session.send(f"receive {second} 3000")[0])[2] == {7: "0006"}
        assert session.send("callbacks") == [f"{first}:2"]
        # Lost again, and forgotten: auto-reconnect works once nothing depends on the session.
        assert session.send("read 2 0 2") == ["0000"]
        assert session.send("reconnect") == ["generation 2"]
        assert session.send("lost") == [f"1 {second}"]
        assert session.send("forget-lost") == ["ok"]
        assert session.send("lost") == ["0"]
        assert session.send("read 2 0 2") == ["0000"]
        time.sleep(1.1)
        assert session.send("read 2 0 2") == ["0000"]
        assert session.send("reconnect") == ["generation 4"]
    finally:
        errors = session.close()
    assert "auto-reconnect does not rebuild" in errors, errors


def check_lost_twice(server: Server, db: object) -> None:
    """A subscription still waiting to be restored outlives a second lost session, also when the
    PLC gave the subscription lost with it the same id: ids start again with every session."""
    getattr(db, "write")(0, b"\x00\x05\x00\x09")
    session = Session(server.port)
    try:
        old = session.send("subscribe --cycle 20 8A0E0001.2=7")[0]
        assert session.send("reconnect") == ["generation 1"]
        # The emulator counts its object ids up across sessions; a PLC does not.
        setattr(server, "_next_object_id", int(old))
        assert session.send("subscribe --cycle 20 8A0E0001.3=8") == [old]
        assert session.send("reconnect") == ["generation 2"]
        assert session.send("lost") == [f"2 {old} {old}"]
        restored = session.send("resubscribe")[0].split()
        assert restored[0] == "2", restored
        values = {}
        for entry in restored[1:]:
            values.update(notification(session.send(f"receive {entry.split('=')[1]} 3000")[0])[2])
        assert values == {7: "0005", 8: "0009"}, values
    finally:
        session.close()


def case_reconnect() -> None:
    server = make_server(rst_after_symbolic_read=True)
    server.start(host="127.0.0.1", port=0)
    try:
        check_reconnect(server.port)
    finally:
        server.stop()
    server = Server(rst_after_symbolic_read=True)
    db = server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
    server.register_raw_db(2, bytearray(16))
    server.start(host="127.0.0.1", port=0)
    try:
        check_resubscribe(server.port, db)
    finally:
        server.stop()
    server = Server()
    db = server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0), (3,): ("Int", 2, 0)})
    server.start(host="127.0.0.1", port=0)
    try:
        check_lost_twice(server, db)
    finally:
        server.stop()
    # A SessionKey session: the new session derives its key with the same key2 again.
    server = session_key_server("01:BD426B091F08731A", rst_after_symbolic_read=True)
    try:
        check_reconnect(server.port, KEY2_FLAGS)
    finally:
        server.stop()
    if not tls_available():
        return
    with tempfile.TemporaryDirectory() as directory:
        cert, key, _ = certificates(Path(directory))
        server = make_server(ProtocolVersion.V2, rst_after_symbolic_read=True)
        server.start(host="127.0.0.1", port=0, use_tls=True, tls_cert=cert, tls_key=key)
        try:
            check_reconnect(server.port, ["--tls", "--ca", cert])
        finally:
            server.stop()


class UntimedServer(Server):
    """Refuses an EXPLORE of a type-info object, as PLCs did before the emulator answered it."""

    def _type_object(self, explore_id: int) -> Any:
        return None


class TimedServer(UntimedServer):
    """Answers an EXPLORE of a generated type-info object for its modification time (529),
    as PLCSIM Advanced V8.0 does (the capture in s7commplus tests/test_s7_stale_tags.py);
    so does the plain emulator."""

    def _typed_db(self, explore_id: int) -> Any:
        for db in self._data_blocks.values():
            if db.generated_type_info_rid == explore_id:
                return db
        return None

    def _explore_object_exists(self, explore_id: int) -> bool:
        return self._typed_db(explore_id) is not None or bool(super()._explore_object_exists(explore_id))

    def _handle_explore(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        explore_id = struct.unpack_from(">I", request_data)[0] if len(request_data) >= 4 else 0
        db = self._typed_db(explore_id)
        if db is None:
            return super()._handle_explore(seq_num, session_id, request_data)  # type: ignore[no-any-return]
        response = bytearray(self._build_response_header(FunctionCode.EXPLORE, seq_num))
        response += encode_uint32_vlq(0) + b"\xa1" + struct.pack(">I", explore_id) + encode_uint32_vlq(0x37F) + b"\x20\x00"
        response += b"\xa3" + encode_uint32_vlq(529) + bytes([0x00, DataType.ULINT]) + encode_uint64_vlq(db.interface_modified_ns)
        return bytes(response + b"\xa2" + struct.pack(">I", 0))


def check_program_changed(server: Server, timed: bool) -> None:
    session = Session(server.port)
    try:
        assert session.send("program-changed") == ["changed"]  # no catalog yet: browses one
        if not timed:
            # The emulator does not answer the time check: browse again once, then check the
            # block by the block list only.
            assert session.send("program-changed") == ["changed"]
        assert session.send("program-changed") == ["unchanged"]
        assert session.send("program-changed") == ["unchanged"]
        server.register_raw_db(9, bytearray(4))  # a download that adds a block
        assert session.send("program-changed") == ["changed"]
        assert session.send("program-changed") == ["unchanged"]
        db = getattr(server, "_data_blocks")[5]
        db.interface_modified_ns += 1  # a download that changes DB5's interface only
        assert session.send("program-changed") == ["changed" if timed else "unchanged"]
        assert session.send("program-changed") == ["unchanged"]
        assert session.send("read-value DB5.count") == ["0"]
    finally:
        session.close()


def case_program_changed() -> None:
    for server_class in (UntimedServer, TimedServer):
        server = server_class()
        server.register_db(5, {"temperature": ("Real", 0), "count": ("DInt", 4)}, size=8)
        server.start(host="127.0.0.1", port=0)
        try:
            check_program_changed(server, timed=server_class is TimedServer)
        finally:
            server.stop()


def case_explore_xml() -> None:
    """explore-xml decompresses the same document as the Python client's explore_xml, with
    the preset dictionaries the installed s7commplus package carries."""
    import s7commplus

    dictionaries = str(Path(s7commplus.__file__).parent / "zlib_dicts")
    server = make_server()
    comments = '<LineComm><Comment Path="1"><DictEntry Language="de-DE">Temperatur \u00b0C</DictEntry></Comment></LineComm>'
    server.add_explore_document(0x8A0E0005, Ids.DATA_INTERFACE_LINE_COMMENTS, 0x3C55436A, comments)
    server.add_explore_document(0x8A0E0001, Ids.BLOCK_IDENT_ES, 0x5814B03B, '<IdentES><DatablockType type="SharedDB"/></IdentES>')
    server.start(host="127.0.0.1", port=0)
    try:
        for explore_id in (0, 0x8A0E0001, 0x8A0E0002):
            with Client() as client:
                client.connect("127.0.0.1", port=server.port)
                expected = client.explore_xml(explore_id)
            if explore_id == 0:
                assert expected is not None
            command = [CLI, "--zlib-dicts", dictionaries, "127.0.0.1", str(server.port), "explore-xml", str(explore_id)]
            result = subprocess.run(command, capture_output=True, timeout=TIMEOUT)
            assert result.returncode == 0, result.stderr
            got = result.stdout.decode("utf-8").rstrip("\r\n")
            assert got == ("none" if expected is None else expected), (explore_id, got, expected)
    finally:
        server.stop()


def property_lines(p: Any) -> list[str]:
    """The lines `block-properties` prints for a Python BlockProperties."""
    out: list[str] = []
    for field in ("name", "number"):
        if getattr(p, field) is not None:
            out.append(f"{field}\t{getattr(p, field)}")
    if p.language is not None:
        out.append(f"language\t{p.language}\t{p.language_name if not p.language_name.startswith('language ') else '-'}")
    for field in ("load_memory", "work_memory"):
        if getattr(p, field) is not None:
            out.append(f"{field}\t{getattr(p, field)}")
    for field in ("block_modified", "interface_modified", "data_modified", "last_loaded"):
        if getattr(p, field + "_ns") is not None:
            out.append(f"{field}\t{getattr(p, field + '_ns')}")
    out += [f"title\t{language}\t{text}" for language, text in p.title.items()]
    out += [f"comment\t{language}\t{text}" for language, text in p.comment.items()]
    for field in ("author", "family", "user_defined_id", "version", "block_type"):
        if getattr(p, field) is not None:
            out.append(f"{field}\t{getattr(p, field)}")
    if p.db_kind is not None:
        out.append(f"db_kind\t{p.db_kind}")
    for field in ("db_type_name", "db_type_number", "datablock_type"):
        if getattr(p, field) is not None:
            out.append(f"{field}\t{getattr(p, field)}")
    if p.type_info_rid is not None:
        out.append(f"type_info_rid\t0x{p.type_info_rid:08x}")
    out.append(f"is_failsafe\t{'yes' if p.is_failsafe else 'no'}")
    return out


def case_block_properties() -> None:
    """block-properties prints what the Python client's block_properties returns, for data
    blocks by name and number and for FBs, FCs and OBs found among the program objects."""
    import s7commplus

    dictionaries = str(Path(s7commplus.__file__).parent / "zlib_dicts")
    server = make_server()
    db = server.register_raw_db(7, bytearray(64))
    db.name = "Recipe"
    db.load_memory = 5814
    db.code_modified_ns = 1796399362453385700
    db.last_loaded_ns = 0x18EE1A24AE389BC4
    db.titles = {1033: "Recipe data", 1031: "Rezeptdaten"}
    db.comments = {1033: "\u00c4 comment"}
    db.ident_es = (
        '<IdentES version="1.0"><HeaderData Author="Tester" Family="Recipes" Name="RCP_01" Version="0.3" />'
        '<DatablockType type="IDBofFB" oftype="FB" ofname="Counter" ofnumber="60" /></IdentES>'
    )
    server.register_program_object(0x8A12003C, Ids.FB_CLASS_RID, "Counter", number=60)
    server.register_program_object(0x8A2002BC, Ids.FB_CLASS_RID, "Alarm", number=700)
    server.register_program_object(0x8A130001, Ids.FC_CLASS_RID, "Scale", number=1)
    server.register_program_object(0x8A320001, Ids.PROGRAM_CYCLE_OB_CLASS_RID, "Main", number=1)
    server.register_program_object(0x8A200004, Ids.FB_CLASS_RID, "TON", number=4)
    server.register_program_object(0x8A210014, Ids.FC_CLASS_RID, "BLKMOV", number=20)
    server.start(host="127.0.0.1", port=0)
    try:
        cases = [("SFB", "TON"), ("SFC", 20), ("DB", "Recipe"), ("DB", 7), ("DB", 1), ("DB", "DB5"), ("FB", "Counter"), ("FB", 700), ("FC", 1), ("OB", "Main")]
        with Client() as client:
            client.connect("127.0.0.1", port=server.port)
            expected = [property_lines(client.block_properties(block, block_type=kind)) for kind, block in cases]
        for (kind, block), want in zip(cases, expected):
            command = [CLI, "--zlib-dicts", dictionaries, "127.0.0.1", str(server.port), "block-properties", kind, str(block)]
            result = subprocess.run(command, capture_output=True, timeout=TIMEOUT)
            assert result.returncode == 0, result.stderr
            got = result.stdout.decode("utf-8").replace("\r\n", "\n").splitlines()
            assert got == want, (kind, block, got, want)
        assert "Tester" in "".join(expected[2]) and "instance" in "".join(expected[2])
        run(server.port, "block-properties", "FB", "Nothing", expect=1)
        run(server.port, "block-properties", "DB", "0", expect=1)
    finally:
        server.stop()


def case_program() -> None:
    """The commands on the program, its texts, the CPU and its jobs. The SessionKey session
    compares with what the Python client read in the plain one; it uses an S7-1200 key, for
    which the emulator lays out the reply to a DeleteObject as PLCs do."""
    for session_key in (False, True):
        server = (
            SessionKeyServer(
                public_key_fingerprint="01:BD426B091F08731A", session_challenge=CHALLENGE, session_key=SESSION_KEY
            )
            if session_key
            else Server(protocol_version=ProtocolVersion.V1)
        )
        server.register_raw_db(1, bytearray(range(16)))
        server.register_raw_db(7, bytearray(4)).titles = {1033: "Recipe data", 1031: "Rezeptdaten"}
        server.stored_traces[0x71000002] = StoredTrace(
            0x71000002, "Motor", None, None, 3, 1000, b"req", b"trg", b"int", b"res", b"samples"
        )
        # The 49th session would else have the id of the PROFINET interface.
        setattr(server, "_next_session_id", 0x3C0)
        server.start(host="127.0.0.1", port=0)
        key = KEY2_FLAGS if session_key else []

        def cli(port: int, *args: str, flags: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
            command = [CLI, *key, *flags, "127.0.0.1", str(port), *args]
            return subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=TIMEOUT)

        def expect(condition: bool, message: str) -> None:
            assert condition, message

        try:
            program_checks.program_checks(cli, expect, server.port, session_key)
        finally:
            server.stop()


def escaped(text: str) -> str:
    """Text as the CLI prints it: tab, newline, carriage return and backslash escaped."""
    return text.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def case_comments() -> None:
    """comments prints what the Python client's get_comments returns: a DB's own comments,
    those of the UDT a member is typed with and of the FB an instance DB is declared of,
    and a process area's tag comments; find falls back from an element to its array."""
    import s7commplus

    dictionaries = str(Path(s7commplus.__file__).parent / "zlib_dicts")
    interface, line_comments, tags, tag_comments = 0x66052B13, 0x3C55436A, 0xCE9B821B, 0xE2729EA1
    motor = (
        '<Part Kind="DataTypeSource" Block="Motor"><Payload><Root>'
        '<Member ID="51" Name="speed" RID="0x02000008" /><Member ID="52" Name="current" RID="0x02000008" />'
        "</Root></Payload></Part>"
    )
    pump = (
        '<Part Kind="BlockSource" Block="Pump"><Payload><Root><Member ID="5" Name="Static" SubPartIndex="0" /></Root>'
        '</Payload><SubParts><Part Kind="StaticSection"><Payload><Member>'
        '<Member ID="51" Name="running" RID="0x02000001" /></Member></Payload></Part></SubParts></Part>'
    )

    def comment(path: str, **texts: str) -> str:
        entries = "".join(f'<DictEntry Language="{language.replace("_", "-")}">{text}</DictEntry>' for language, text in texts.items())
        return f'<Comment Path="{path}">{entries}</Comment>'

    def comments(*items: str) -> str:
        return f'<InterfaceLineComments><Part Kind="Comments">{"".join(items)}</Part></InterfaceLineComments>'

    server = make_server()
    server.register_raw_db(1, bytearray(16)).name = "Tank"
    server.register_raw_db(2, bytearray(16)).name = "PumpData"
    server.register_program_object(0x8A120001, Ids.FB_CLASS_RID, "Pump", number=1)
    server.register_program_object(0x89FD0001, Ids.UDT_CLASS_RID, "Motor")
    tank = (
        '<BlockInterface><Part Kind="DBSource" Block="Tank"><Payload><Root>'
        '<Member ID="51" Name="level" RID="0x02000005" />'
        "<Member ID=\"52\" Name=\"motor\" RID=\"0x91000001\" Type='\"Motor\"' />"
        '<Member ID="53" Name="limits" RID="0x02010005" Type="Array[0..2] of Int" />'
        "</Root></Payload></Part></BlockInterface>"
    )
    server.add_explore_document(0x8A0E0001, Ids.DATA_INTERFACE_INTERFACE_DESCRIPTION, interface, tank)
    server.add_explore_document(
        0x8A0E0001,
        Ids.DATA_INTERFACE_LINE_COMMENTS,
        line_comments,
        comments(comment("51", en_US="Tank level", de_DE="F\u00fcllstand"), comment("53", en_US="Limits\tlow"),
                 comment("52:51", en_US="Plant motor speed")),
    )  # fmt: skip
    pump_values = f'<BlockInterface><Part Kind="Values" Block="PumpData"><SubParts>{pump}</SubParts></Part></BlockInterface>'
    server.add_explore_document(0x8A0E0002, Ids.DATA_INTERFACE_INTERFACE_DESCRIPTION, interface, pump_values)
    server.add_explore_document(0x8A120001, Ids.DATA_INTERFACE_INTERFACE_DESCRIPTION, interface, f"<BlockInterface>{pump}</BlockInterface>")
    server.add_explore_document(0x8A120001, Ids.DATA_INTERFACE_LINE_COMMENTS, line_comments, comments(comment("51", en_US="Pump running")))
    server.add_explore_document(0x89FD0001, Ids.DATA_INTERFACE_INTERFACE_DESCRIPTION, interface, f"<BlockInterface>{motor}</BlockInterface>")
    server.add_explore_document(
        0x89FD0001, Ids.DATA_INTERFACE_LINE_COMMENTS, line_comments,
        comments(comment("51", en_US="Motor speed", de_DE="Drehzahl"), comment("52", en_US="Motor current")),
    )  # fmt: skip
    server.add_explore_document(
        Ids.NATIVE_THE_I_AREA_RID, Ids.DATA_INTERFACE_INTERFACE_DESCRIPTION, tags,
        '<IdentContainer><Ident Name="Start" LID="7" /><Ident Name="Drive" LID="9"><UserDataType>Motor</UserDataType></Ident></IdentContainer>',
    )  # fmt: skip
    server.add_explore_document(
        Ids.NATIVE_THE_I_AREA_RID, Ids.DATA_INTERFACE_LINE_COMMENTS, tag_comments,
        '<CommentDictionary><TagLineComments><Comment RefID="7"><DictEntry Language="en-US">Start button</DictEntry>'
        "</Comment></TagLineComments></CommentDictionary>",
    )  # fmt: skip
    server.start(host="127.0.0.1", port=0)
    try:
        queries = ["Tank.limits[2]", "Tank.motor.speed", "PumpData.running", "IArea.Drive.current", "Tank.nothing"]
        with Client() as client:
            client.connect("127.0.0.1", port=server.port)
            expected = client.get_comments()
        want = [f"{escaped(name)}\t{escaped(language)}\t{escaped(text)}" for name in expected for language, text in expected._entries[name].items()]
        base = [CLI, "--zlib-dicts", dictionaries, "127.0.0.1", str(server.port), "comments"]
        result = subprocess.run(base, capture_output=True, timeout=TIMEOUT)
        assert result.returncode == 0, result.stderr
        got = result.stdout.decode("utf-8").replace("\r\n", "\n").splitlines()
        assert got == want, (got, want)
        assert len(expected) >= 8 and expected["IArea.Start"] == "Start button", dict(expected)
        result = subprocess.run(base + queries, capture_output=True, timeout=TIMEOUT)
        assert result.returncode == 0, result.stderr
        got = result.stdout.decode("utf-8").replace("\r\n", "\n").splitlines()
        want = [f"{name}\t{escaped(expected.find(name) or '-')}" for name in queries]
        assert got == want, (got, want)
        assert got[0] == "Tank.limits[2]\tLimits\\tlow" and got[-1] == "Tank.nothing\t-", got
    finally:
        server.stop()


# The SessionKey emulator's challenge and the key2 the CLI uses instead of a random one.
CHALLENGE = bytes(range(20))
KEY2 = bytes(range(100, 124))
SESSION_KEY = derive_session_key(KEY2, CHALLENGE)
KEY2_FLAGS = ["--test-key2", KEY2.hex()]


class SessionKeyServer(Server):
    """The emulator in SessionKey mode, with the ServerSessionVersion struct id as a 4-byte
    word as a real CPU 1214C writes it (s7commplus-lean integration/sessionkey_emulator.py,
    s7commplus#136 and #151)."""

    def _process_request(self, data: bytes, session_id: int, *args: Any, **kwargs: Any) -> Any:
        # The emulator also takes unsealed requests in a SessionKey session; a PLC does not.
        function = struct.unpack_from(">H", data, 7)[0]
        if session_id != 0 and data[1] != ProtocolVersion.V3 and not (
            function == FunctionCode.SET_MULTI_VARIABLES and self._is_session_setup_write(data[18:])
        ):
            raise ConnectionError(f"unsealed request 0x{function:04X} in a SessionKey session")
        return super()._process_request(data, session_id, *args, **kwargs)

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        paom = b"1;6ES7 215-1AG40-0XB0 ;V4.2"
        return (
            bytes([0x00, DataType.STRUCT])
            + struct.pack(">I", 314)
            + encode_uint32_vlq(315)
            + bytes([0x00, DataType.UDINT])
            + encode_uint32_vlq(ProtocolVersion.V1)
            + encode_uint32_vlq(319)
            + bytes([0x00, DataType.WSTRING])
            + encode_uint32_vlq(len(paom))
            + paom
            + bytes([0x00])
        )


class FamilyOnlyServer(SessionKeyServer):
    """Names only its key family in the CreateObject reply, as some PLCs do, while it still
    checks the SecurityKey against its full fingerprint."""

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        full = self._public_key_fingerprint
        self._public_key_fingerprint = full[:2] if full else full
        try:
            return super()._handle_create_object(seq_num, request_data)  # type: ignore[no-any-return]
        finally:
            self._public_key_fingerprint = full


class UnnamedKeyServer(SessionKeyServer):
    """A CPU 1512SP F-1 PN on FW V1.8.4 as the lab saw it: its CreateObject names no public key,
    and a SecurityKey for another key resets the connection instead of being refused."""

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        paom = b"1;6ES7 512-1SK01-0AB0;V1.8"
        return (
            bytes([0x00, DataType.STRUCT])
            + struct.pack(">I", 314)
            + encode_uint32_vlq(315)
            + bytes([0x00, DataType.UDINT])
            + encode_uint32_vlq(ProtocolVersion.V1)
            + encode_uint32_vlq(319)
            + bytes([0x00, DataType.WSTRING])
            + encode_uint32_vlq(len(paom))
            + paom
            + bytes([0x00])
        )

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        full = self._public_key_fingerprint
        self._public_key_fingerprint = ""  # the emulator sends the challenge only with a fingerprint
        try:
            return super()._handle_create_object(seq_num, request_data)  # type: ignore[no-any-return]
        finally:
            self._public_key_fingerprint = full

    @staticmethod
    def _check_qualifier(request_data: bytes) -> None:
        """Reset on the V1 ObjectQualifier layout of a data request: a 4-byte key qualifier, then the
        IntegrityId and the 4-byte fill. The CPU accepts only the V2 layout (a VLQ and a
        terminator) on its V1 SessionKey session."""
        at = request_data.rfind(bytes([0x89, 0x6B, 0x00, DataType.UDINT]))
        rest = request_data[at + 4 :] if at >= 0 else b""
        if len(rest) >= 9 and rest[:4] == bytes(4):
            _, consumed = decode_uint32_vlq(rest, 4)
            if len(rest) - 4 - consumed == 4:
                raise ConnectionResetError("V1 ObjectQualifier layout")

    def _handle_get_multi_variables(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        self._check_qualifier(request_data)
        return super()._handle_get_multi_variables(seq_num, session_id, request_data)  # type: ignore[no-any-return]

    def _handle_set_multi_variables(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        if self._is_session_setup_write(request_data):
            if not self._is_valid_session_key_setup(request_data):
                raise ConnectionResetError("wrong SecurityKey")
        else:
            self._check_qualifier(request_data)
        return super()._handle_set_multi_variables(seq_num, session_id, request_data)  # type: ignore[no-any-return]


class BlobKeyServer(UnnamedKeyServer):
    """A CPU 1215C (6ES7 215-1HG40-0XB0) on FW V4.0: its CreateObject names no public key, and it
    verifies frames with the key inside the SecurityKey blob instead of the one derived from it
    (gijzelaerr/s7commplus-python#335). It is only tested with the V2 ObjectQualifier in the session
    setup, so this emulator refuses the V1 one."""

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        return SessionKeyServer._build_server_session_version_struct().replace(  # type: ignore[no-any-return]
            b"1;6ES7 215-1AG40-0XB0 ;V4.2", b"1;6ES7 215-1HG40-0XB0 ;V4.0"
        )

    def _is_valid_session_key_setup(self, request_data: bytes) -> bool:
        v2_qualifier = bytes.fromhex("896b0004") + bytes(6)
        return request_data.endswith(v2_qualifier) and super()._is_valid_session_key_setup(request_data)


class HighOmsServer(SessionKeyServer):
    """An S7-1200 that reports SystemOMS 897 (CPU 1214C 6ES7 214-1AG40-0XB0, FW V4.7): it refuses a
    password unless the session setup echoed the legacy SystemOMS 704 (gijzelaerr/s7commplus-python#353).
    To show that a client without a password echoes the PLC's own value, this emulator refuses
    the reads of a session that echoed 704 and gave no password."""

    _echoed_legacy = False
    _legitimated = False

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        element = encode_uint32_vlq(315) + bytes([0x00, DataType.UDINT])
        struct_value = SessionKeyServer._build_server_session_version_struct().replace(
            b"1;6ES7 215-1AG40-0XB0 ;V4.2", b"1;6ES7 214-1AG40-0XB0 ;V4.7"
        )
        reported = element + encode_uint32_vlq(ProtocolVersion.V1)
        assert struct_value.count(reported) == 1
        return struct_value.replace(reported, element + encode_uint32_vlq(897))

    def _is_valid_session_key_setup(self, request_data: bytes) -> bool:
        element = encode_uint32_vlq(315) + bytes([0x00, DataType.UDINT])
        self._echoed_legacy = element + encode_uint32_vlq(704) in request_data
        self._legitimated = False
        return (self._echoed_legacy or element + encode_uint32_vlq(897) in request_data) and (
            super()._is_valid_session_key_setup(request_data)
        )

    def _handle_set_var_substreamed(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        if not self._echoed_legacy:
            return self._build_error_response(seq_num, session_id, FunctionCode.SET_VAR_SUBSTREAMED)
        self._legitimated = True
        return super()._handle_set_var_substreamed(seq_num, session_id, request_data)

    def _handle_get_multi_variables(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        if self._echoed_legacy and not self._legitimated:
            return self._build_error_response(seq_num, session_id, FunctionCode.GET_MULTI_VARIABLES)
        return super()._handle_get_multi_variables(seq_num, session_id, request_data)


def session_key_server(fingerprint: str, family_only: bool = False, **options: object) -> Server:
    server_class = FamilyOnlyServer if family_only else SessionKeyServer
    server = server_class(
        public_key_fingerprint=fingerprint, session_challenge=CHALLENGE, session_key=SESSION_KEY, **options
    )
    server.register_raw_db(1, bytearray(range(64)))
    server.register_raw_db(2, bytearray(256))
    server.register_raw_db(3, bytearray(b"\xaa" * 16), read_only=True)
    server.register_db(
        5,
        {"temperature": ("Real", 0), "count": ("DInt", 4), "running": ("Bool", 8)},
        size=16,
    )
    server.start(host="127.0.0.1", port=0)
    return server


def case_session_key() -> None:
    for fingerprint in ("01:BD426B091F08731A", "00:0448ACCBD5A0BFD2"):
        for fragments in (None, 8):
            label = f"family {fingerprint[:2]}" + (", 8-byte fragments" if fragments else "")
            server = session_key_server(fingerprint, max_response_pdu=fragments)
            try:
                info = run(server.port, "info", tls=KEY2_FLAGS)
                assert info[-2:] == ["session-key", fingerprint], (label, info)
                check_session_info(server.port, "6ES7 215-1AG40-0XB0 V4.2 CPU 1215C DC/DC/DC s7-1200", "1 -", KEY2_FLAGS)
                check_reads_and_writes(server.port, server, tls=KEY2_FLAGS)
                check_cpu(server.port, server, tls=KEY2_FLAGS)
                assert run(server.port, "read", "1", "2", "4", tls=KEY2_FLAGS, password="secret") == ["02030405"]
                # Another key2 gives another session key, whose frames the emulator refuses.
                run(server.port, "read", "1", "0", "1", tls=["--test-key2", "00" * 24, "--timeout", "2000"], expect=1)
            finally:
                server.stop()
            # A renewal: the emulator serves the challenge at 303 only with a protection
            # level and a password, and accepts one renewal to the key it is given.
            server = session_key_server(
                fingerprint,
                max_response_pdu=fragments,
                protection_level=AccessLevel.FULL_ACCESS,
                password="secret",
                renewal_session_keys=[SESSION_KEY],
            )
            try:
                assert run(server.port, "renew", tls=KEY2_FLAGS) == ["renewed"], label
                result = subprocess.run(
                    [CLI, *KEY2_FLAGS, "127.0.0.1", str(server.port), "renew"],
                    capture_output=True, text=True, timeout=TIMEOUT,
                )
                assert result.returncode == 1 and "refused the new key" in result.stderr, (label, result.stderr)
                assert run(server.port, "read", "1", "2", "4", tls=KEY2_FLAGS) == ["02030405"], label
            finally:
                server.stop()

    # S7-PLCSIM (key family 03): the P-256 blob is checked byte for byte against s7commplus
    # in test_session_key; here the session runs against the emulator, whose session key
    # derives from key1 on PLCSIM (the CLI's --test-key2 fixes key1 there). The emulator
    # does not lay out PLCSIM's write replies of a multi-request write, so only single
    # writes are made.
    for fragments in (None, 8):
        label = "family 03" + (", 8-byte fragments" if fragments else "")
        server = session_key_server("03:09013727CCBFBF3C", max_response_pdu=fragments)
        try:
            info = run(server.port, "info", tls=KEY2_FLAGS)
            assert info[-2:] == ["session-key", "03:09013727CCBFBF3C"], (label, info)
            run(server.port, "write", "2", "0", "0a0b0c0d", tls=KEY2_FLAGS)
            assert run(server.port, "read", "2", "0", "4", tls=KEY2_FLAGS) == ["0a0b0c0d"], label
            assert run(server.port, "read", "1", "2", "4", tls=KEY2_FLAGS, password="secret") == ["02030405"], label
            result = subprocess.run(
                [CLI, *KEY2_FLAGS, "127.0.0.1", str(server.port), "renew"], capture_output=True, text=True, timeout=TIMEOUT
            )
            assert result.returncode == 1 and "renewal" in result.stderr, (label, result.stderr)
            run(server.port, "read", "1", "0", "1", tls=["--test-key2", "00" * 24, "--timeout", "2000"], expect=1)
        finally:
            server.stop()

    # A PLC that names only its key family: the CLI tries the family's bundled keys, one
    # session each, until the PLC accepts one (the third of family 01 here).
    server = session_key_server("01:BD426B091F08731A", family_only=True)
    try:
        info = run(server.port, "info", tls=KEY2_FLAGS)
        assert info[-2:] == ["session-key", "01:BD426B091F08731A"], info
        named = KEY2_FLAGS + ["--session-key-fingerprint", "01:BD426B091F08731A"]
        assert run(server.port, "read", "1", "2", "4", tls=named) == ["02030405"]
        for other, message in (("01:A95850575DF7B3DE", "refused the SecurityKey"), ("00:0448ACCBD5A0BFD2", "does not belong")):
            result = subprocess.run(
                [CLI, *KEY2_FLAGS, "--session-key-fingerprint", other, "127.0.0.1", str(server.port), "info"],
                capture_output=True, text=True, timeout=TIMEOUT,
            )
            assert result.returncode == 1 and message in result.stderr, (other, result.stderr)
    finally:
        server.stop()

    # A PLC that names no key and resets the connection on a wrong one (the lab's CPU 1512SP F-1
    # PN, FW V1.8.4): the client recognises an S7-1500 from the device string and tries the
    # family-00 keys, one session each, until the second one is accepted. Reads (browse's
    # GetMultiVariables) and writes then use the V2 ObjectQualifier layout, which that CPU needs.
    server = UnnamedKeyServer(public_key_fingerprint="00:181B7B0847D11694", session_challenge=CHALLENGE, session_key=SESSION_KEY)
    server.register_raw_db(2, bytearray(16))
    server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
    server.start(host="127.0.0.1", port=0)
    try:
        info = run(server.port, "info", tls=KEY2_FLAGS)
        assert info[-2:] == ["session-key", "00:181B7B0847D11694"], info
        run(server.port, "write", "2", "0", "0a0b", tls=KEY2_FLAGS)
        assert run(server.port, "read", "2", "0", "2", tls=KEY2_FLAGS) == ["0a0b"]
    finally:
        server.stop()

    # An S7-1200 on FW V4.0: no key, and the key inside the blob signs the frames.
    server = BlobKeyServer(public_key_fingerprint="01:BD426B091F08731A", session_challenge=CHALLENGE, session_key=KEY2)
    server.register_raw_db(2, bytearray(16))
    server.start(host="127.0.0.1", port=0)
    try:
        info = run(server.port, "info", tls=KEY2_FLAGS)
        assert info[-2:] == ["session-key", "01:BD426B091F08731A"], info
        run(server.port, "write", "2", "0", "0a0b", tls=KEY2_FLAGS)
        assert run(server.port, "read", "2", "0", "2", tls=KEY2_FLAGS) == ["0a0b"]
    finally:
        server.stop()

    # An S7-1200 that reports SystemOMS 897: it takes a password only after a setup that echoed 704, and a
    # client without a password echoes 897.
    server = HighOmsServer(public_key_fingerprint="01:BD426B091F08731A", session_challenge=CHALLENGE, session_key=SESSION_KEY)
    server.register_raw_db(2, bytearray([1, 2, 3, 4]))
    server.start(host="127.0.0.1", port=0)
    try:
        assert run(server.port, "read", "2", "0", "4", tls=KEY2_FLAGS, password="secret") == ["01020304"]
        assert run(server.port, "read", "2", "0", "4", tls=KEY2_FLAGS) == ["01020304"]
    finally:
        server.stop()

    # Subscriptions in a SessionKey session: notifications come sealed too.
    for fingerprint in ("01:BD426B091F08731A", "00:0448ACCBD5A0BFD2"):
        server = SessionKeyServer(public_key_fingerprint=fingerprint, session_challenge=CHALLENGE, session_key=SESSION_KEY)
        db = server.register_symbolic_db(1, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)})
        server.start(host="127.0.0.1", port=0)
        try:
            check_subscriptions(server.port, db, tls=KEY2_FLAGS)
        finally:
            server.stop()


def main() -> int:
    global CLI, EXAMPLE, FIXTURES
    arguments = sys.argv[1:]
    if arguments[:1] == ["--fixtures"] and len(arguments) > 1:
        FIXTURES = Path(arguments[1])
        arguments = arguments[2:]
    if len(arguments) not in (1, 2):
        print(__doc__)
        return 2
    CLI = arguments[0]
    EXAMPLE = arguments[1] if len(arguments) == 2 else ""
    cases: list[tuple[str, Callable[[], None]]] = [
        ("V1", case_v1),
        ("parallel reads", case_parallel_reads),
        ("browse requests", case_browse_requests),
        ("browse", case_browse),
        ("tags", case_tags),
        ("subscriptions", case_subscriptions),
        ("V1 SessionKey", case_session_key),
        ("reconnect", case_reconnect),
        ("program change", case_program_changed),
        ("explore_xml", case_explore_xml),
        ("block properties", case_block_properties),
        ("comments", case_comments),
        ("program", case_program),
    ]
    if tls_available():
        cases.append(("V2 over TLS", case_v2_tls))
        cases.append(("legitimation", case_legitimation))
    else:
        print("skipping the TLS cases: the CLI was built without TLS")
    for name, case in cases:
        case()
        print(f"{name}: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
