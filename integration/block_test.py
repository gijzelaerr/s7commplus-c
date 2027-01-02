"""Compare the C block properties and XML reader with the Python s7commplus client's.

    python integration/block_test.py [--fixtures DIR] [--seed N] build/s7commplus-blob-oracle

Feeds s7commplus-blob-oracle EXPLORE replies of blocks (built with every attribute in
several forms, and, with --fixtures, the replies captured from a CPU 1512SP in
block_properties_1512sp_v184.py), cut short and with bytes changed, and checks that it
decodes them as s7commplus.block_properties.parse_block_properties does. Then it checks
the XML reader against xml.etree.ElementTree.fromstring on generated and broken documents.
The oracle loads the preset dictionaries from the installed s7commplus package.
"""

from __future__ import annotations

import argparse
import random
import runpy
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import s7commplus
from s7commplus.blob_decompressor import compress_blob
from s7commplus.block_properties import BlockProperties, parse_block_properties
from s7commplus.codec import encode_pvalue_blob, encode_pvalue_sparse_wstrings
from s7commplus.protocol import DataType, ElementID, Ids
from s7commplus.vlq import encode_uint32_vlq, encode_uint64_vlq
from s7commplus.zlib_dicts import ZLIB_DICT_IDENTITIES

IDENT_ES = ZLIB_DICT_IDENTITIES[0x5814B03B]
CLASSES = [Ids.DB_CLASS_RID, Ids.FB_CLASS_RID, Ids.FC_CLASS_RID, 2640, 2647, 1]


def text(value: str | None) -> str:
    if value is None:
        return "-"
    value = value.split("\0")[0]  # the C API hands out NUL-terminated strings
    return "=" if value == "" else value.encode("utf-8").hex()


def number(value: int | None) -> str:
    return "-" if value is None else str(value)


def texts(values: dict[str, str]) -> str:
    return ",".join(f"{text(language)}:{text(value)}" for language, value in values.items())


def show(p: BlockProperties) -> str:
    fields = [
        text(p.name),
        number(p.number),
        number(p.language),
        number(p.load_memory),
        number(p.work_memory),
        number(p.block_modified_ns),
        number(p.interface_modified_ns),
        number(p.data_modified_ns),
        number(p.last_loaded_ns),
        texts(p.title),
        texts(p.comment),
        text(p.author),
        text(p.family),
        text(p.user_defined_id),
        text(p.version),
        p.block_type or "-",
        "-" if p.db_kind is None else str(p.db_kind),
        text(p.db_type_name),
        number(p.db_type_number),
        text(p.datablock_type),
        number(p.type_info_rid),
        "1" if p.is_failsafe else "0",
    ]
    return "|".join(fields)


def python_props(reply: bytes, rid: int) -> str:
    try:
        return show(parse_block_properties(reply, rid))
    except ValueError:
        return "err"


def attribute(attribute_id: int, value: bytes) -> bytes:
    return bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute_id) + value


def ident_es(rng: random.Random) -> str:
    header = " ".join(
        f'{name}="{rng.choice(["Tester", "Ä &amp; B", "", "0.1", "x&#65;y"])}"'
        for name in rng.sample(["Author", "Family", "Name", "Version"], rng.randrange(5))
    )
    datablock = rng.choice(
        [
            "",
            '<DatablockType type="SharedDB" />',
            '<DatablockType type="IDBofFB" oftype="FB" ofname="Motor" ofnumber="60" />',
            '<DatablockType type="DBOfType" oftype="UDT" ofname="Udt" ofnumber=" 3_0 " />',
            '<DatablockType type="DBOfType" oftype="FB" ofnumber="x" />',
            '<DatablockType type="TechnoDB" />',
            '<DatablockType oftype="FB" />',
        ]
    )
    document = f'<IdentES version="1.0"><HeaderData {header} />{datablock}<IsSystem>false</IsSystem></IdentES>'
    return rng.choice([document, document, document.replace("</IdentES>", ""), "<a/>", "<?xml version='1.0'?>" + document])


def build_reply(rng: random.Random) -> tuple[bytes, int]:
    rid = rng.choice([0x8A0E0028, 0x8A12003C, 0x8A320001, 0x8A200004, 0x8A210014])
    number = rng.randrange(1, 70)
    choices = [
        lambda: attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, bytes([0, DataType.WSTRING, 5]) + rng.choice([b"DB_40", b"D\x00B\x00x", b"\xff\xfeab"])),
        lambda: attribute(Ids.BLOCK_BLOCK_NUMBER, bytes([0, rng.choice([DataType.UINT, DataType.UDINT, DataType.REAL])]) + encode_uint32_vlq(number)),
        lambda: attribute(Ids.BLOCK_BLOCK_LANGUAGE, bytes([0, DataType.UINT]) + encode_uint32_vlq(rng.choice([4, 5, 999]))),
        lambda: attribute(Ids.BLOCK_LOAD_MEMORY, bytes([0, DataType.UDINT]) + encode_uint32_vlq(rng.randrange(1 << 20))),
        lambda: attribute(Ids.BLOCK_WORK_MEMORY, bytes([0, DataType.USINT, rng.randrange(256)])),
        lambda: attribute(Ids.BLOCK_CODE_MODIFIED, bytes([0, DataType.ULINT]) + encode_uint64_vlq(rng.randrange(1 << 62))),
        lambda: attribute(Ids.BLOCK_INTERFACE_MODIFIED, bytes([0, DataType.TIMESTAMP]) + rng.randbytes(8)),
        lambda: attribute(Ids.BLOCK_DATA_MODIFIED, bytes([0x10, DataType.ULINT, 1]) + encode_uint64_vlq(5)),
        lambda: attribute(Ids.BLOCK_LAST_LOADED, bytes([0x80, DataType.TIMESTAMP]) + rng.randbytes(8)),
        lambda: attribute(
            rng.choice([Ids.AS_OBJECT_ES_TITLE, Ids.AS_OBJECT_ES_COMMENT]),
            encode_pvalue_sparse_wstrings({rng.choice([1032, 1034, 3083, 1035, 4000, 1]): rng.choice(["Titel", "x", "Ä"]) for _ in range(3)}),
        ),
        lambda: attribute(Ids.AS_OBJECT_ES_TITLE, bytes([0x40, DataType.WSTRING]) + b"\x88\x08\x00\x88\x0a\x01y\x00"),
        lambda: attribute(Ids.BLOCK_IDENT_ES, encode_pvalue_blob(rng.randbytes(4) + compress_blob(ident_es(rng), IDENT_ES))),
        lambda: attribute(Ids.BLOCK_IDENT_ES, encode_pvalue_blob(b"\x78\x7d\x58\x14\xb0\x3b" + compress_blob(ident_es(rng), IDENT_ES))),
        lambda: attribute(Ids.DB_TYPE_INFO_RID, bytes([0, DataType.RID]) + struct.pack(">I", rng.choice([0x92000000 | number, 0x93000001, 0x91FD0003, 0x91FF0001, 0x92000001, 7]))),
        lambda: attribute(8201, bytes.fromhex("001018ee1a24b4300000")),
        lambda: attribute(9999, bytes([0, DataType.VARIANT, 1])),  # not decodable: the rest is lost
        lambda: attribute(9998, bytes([0x40, DataType.UDINT, 1, 1, 0])),
        lambda: bytes([ElementID.RELATION]) + encode_uint32_vlq(1) + bytes.fromhex("a2a3a100"),
        lambda: bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", 0x12345678) + b"\x01\x00\x00"
        + attribute(Ids.BLOCK_BLOCK_NUMBER, bytes.fromhex("00030063")) + bytes([ElementID.TERMINATING_OBJECT]),
        lambda: b"\x77",
    ]  # fmt: skip
    body = b"".join(rng.choice(choices)() for _ in range(rng.randrange(1, 14)))
    preamble = rng.choice([b"", b"\xa1\x00", rng.randbytes(3)])
    obj = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid) + encode_uint32_vlq(rng.choice(CLASSES))
    obj += encode_uint32_vlq(rng.choice([0, 2, 0x40000000])) + b"\x00"
    return b"\x00" + preamble + obj + body + bytes([ElementID.TERMINATING_OBJECT]) + struct.pack(">I", 0), rid


def mutations(rng: random.Random, reply: bytes) -> list[bytes]:
    out = [reply]
    for _ in range(6):
        cut = rng.randrange(len(reply))
        out.append(reply[:cut])
        broken = bytearray(reply)
        for _ in range(rng.randrange(1, 4)):
            broken[rng.randrange(len(broken))] = rng.randrange(256)
        out.append(bytes(broken))
    return out


# --- XML ---


def tag(name: str) -> str:
    return "*" if name.startswith("{") else text(name)


def show_element(element: ET.Element) -> str:
    out = "(" + tag(element.tag)
    for name, value in element.attrib.items():
        out += " " + tag(name) + "=" + text(value)
    out += " " + text(element.text)
    for child in element:
        out += show_element(child)
    return out + ")" + text(element.tail)


def python_xml(document: bytes) -> str:
    try:
        root = ET.fromstring(document.decode("utf-8"))
    except (ET.ParseError, UnicodeDecodeError):
        return "err"
    root.tail = None  # the C reader keeps no tail on the root
    return show_element(root)


PIECES = [
    "<a>", "</a>", "<b x='1'/>", '<c y="&lt;&amp;&#x41;&#66;">', "</c>", "text", " ", "\n", "\r\n", "\t", "Ä", "&gt;",
    "<!-- c -->", "<?pi data?>", "<![CDATA[<x>]]>", '<p:q xmlns:p="urn:p"/>', '<d xmlns="urn:d"><e/></d>', "&bad;", "]]>",
    "<f a='1' a='2'/>", "<g\ta = 'v\nw'/>", "&#0;", "&#xD800;", "\x01", "<h/>", "<:i/>", "<1j/>", "<k l=v/>", "<m n='<'/>",
    "<r xml:lang='de'/>", "<s q:z='1'/>", "&#13;", "<t a='&#9;b'/>",
]  # fmt: skip


def xml_documents(rng: random.Random) -> list[bytes]:
    out = []
    for _ in range(400):
        inner = "".join(rng.choice(PIECES) for _ in range(rng.randrange(8)))
        prolog = rng.choice(
            ["", "<?xml version='1.0'?>", "<?xml version='1.0' encoding='utf-8'?>\n", "<!-- x -->", "<!DOCTYPE r>", " "]
        )
        epilog = rng.choice(["", " ", "<!-- y -->", "\n", "<z/>", "text"])
        document = (prolog + "<r>" + inner + "</r>" + epilog).encode("utf-8")
        out.append(document)
        broken = bytearray(document)
        if broken:
            del broken[rng.randrange(len(broken))]
        out.append(bytes(broken))
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("oracle")
    arguments = parser.parse_args()
    rng = random.Random(arguments.seed)
    dictionaries = Path(s7commplus.__file__).parent / "zlib_dicts"

    replies: list[tuple[bytes, int]] = []
    if arguments.fixtures is not None:
        captured = runpy.run_path(str(arguments.fixtures / "block_properties_1512sp_v184.py"))
        rids = {
            "global_db10": 0x8A0E000A,
            "udt_db52": 0x8A0E0034,
            "instance_db60": 0x8A0E003C,
            "fb60": 0x8A12003C,
            "fc60": 0x8A13003C,
        }
        for name, rid in rids.items():
            replies.extend((reply, rid) for reply in mutations(rng, captured[name]))
    for _ in range(500):
        reply, rid = build_reply(rng)
        replies.extend((mutated, rid) for mutated in mutations(rng, reply))

    lines: list[str] = []
    expected: list[str] = []
    for reply, rid in replies:
        lines.append(f"props {rid} {reply.hex()}")
        expected.append(python_props(reply, rid))
    for document in xml_documents(rng):
        lines.append(f"xml {document.hex()}")
        expected.append(python_xml(document))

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
            got = "err"
        if got != want:
            failures += 1
            if failures <= 10:
                print(f"MISMATCH {line[:160]}\n  python {want[:300]}\n  c      {got[:300]}", file=sys.stderr)
    decoded = sum(1 for want in expected if want != "err")
    print(f"{len(lines)} cases ({decoded} decoded), {failures} mismatches")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
