"""Compare the C comment resolver with the Python s7commplus client's.

    python integration/comments_test.py [--seed N] build/s7commplus-blob-oracle

Builds EXPLORE replies of programs: data blocks, FBs and UDTs with generated interfaces
(inline Structs, arrays, sections, members typed with UDTs, FBs and library types, blocks
declared of an FB or a UDT) and LineComm comments, process areas with IntfDescTag tags and
TagLineComm comments, plus corrupt documents, cut and changed bytes. s7commplus-blob-oracle
must resolve each as s7commplus.comments.collect_comments does: the same names in the same
order, the same languages, and the same Comments.find and Comments.languages answers for the
names and their index variants. The oracle loads the preset dictionaries from the
installed s7commplus package.
"""

from __future__ import annotations

import argparse
import logging
import random
import struct
import subprocess
import sys
from pathlib import Path

import s7commplus
from s7commplus.blob_decompressor import compress_blob
from s7commplus.codec import encode_pvalue_blob, encode_pvalue_sparse_blobs
from s7commplus.comments import Comments, collect_comments
from s7commplus.protocol import DataType, ElementID, Ids
from s7commplus.vlq import encode_uint32_vlq, encode_uint64_vlq
from s7commplus.zlib_dicts import ZLIB_DICT_IDENTITIES

INTERFACE = ZLIB_DICT_IDENTITIES[0x66052B13]  # DebugInfo IntfDesc
PLAIN_INTERFACE = ZLIB_DICT_IDENTITIES[0x4B8416F0]  # IntfDesc
LINE_COMMENTS = ZLIB_DICT_IDENTITIES[0x3C55436A]
OLD_LINE_COMMENTS = ZLIB_DICT_IDENTITIES[0x79B2BDA3]
TAG_INTERFACE = ZLIB_DICT_IDENTITIES[0xCE9B821B]
TAG_COMMENTS = ZLIB_DICT_IDENTITIES[0xE2729EA1]
IDENT_ES = ZLIB_DICT_IDENTITIES[0x5814B03B]

AREAS = [80, 81, 82, 83, 84]
TYPE_NAMES = ["Motor", "Pump", "Struct", "Int", "U1", "IEC_TIMER", "DB_A", "Lib"]
LANGUAGES = ["en-US", "de-DE", "fr-FR", "", "nl-NL"]
TEXTS = ["Speed", "Drehzahl", "x & y", "Ä", "  ", "a\nb", "<>"]


def text(value: str | None) -> str:
    if value is None:
        return "-"
    value = value.split("\0")[0]  # the C API hands out NUL-terminated strings
    return "=" if value == "" else value.encode("utf-8").hex()


def escape(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")


class Generator:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng

    def member(self, depth: int, subparts: list[str], ids: list[int]) -> str:
        rng = self.rng
        member_id = rng.choice([*ids, 0, 7, "x", None]) if rng.random() < 0.005 else rng.choice(ids)
        attrs = {
            "Name": rng.choice(["speed", "level", "cfg", "motor", "a", "b", "Struct", "x", "y"]) if rng.random() < 0.97 else "",
            "LID": str(rng.randrange(9)),
        }
        if member_id is not None:
            attrs["ID"] = str(member_id)
        if rng.random() < 0.02:
            attrs["StdO"] = rng.choice(["1", " 2 ", "x"])
        kind = rng.randrange(9) if rng.random() < 0.05 else rng.choice([0, 1, 2, 3, 4, 7])
        body = ""
        if kind == 0:
            attrs["RID"] = f"0x020000{rng.choice([1, 5, 8, 17, 99, 0x1F]):02X}"
        elif kind == 1:
            attrs["RID"] = "0x91000001"
            attrs["Type"] = rng.choice([f'"{rng.choice(TYPE_NAMES)}"', f'Array[0..2] of "{rng.choice(TYPE_NAMES)}"'])
        elif kind == 2:
            attrs["RID"] = "0x02010005"
            attrs["Type"] = rng.choice(["Array[0..2] of Int", "Array[0..1, 0..2] of Int", "Array[0..1] of Struct", "Struct"])
            if attrs["Type"].endswith("Struct") and depth < 3:
                attrs["SubPartIndex"] = str(len(subparts))
                subparts.append(self.structure(depth + 1, subparts))
        elif kind == 3 and depth < 3:
            attrs["RID"] = rng.choice(["0x00000000", "", "0x02000011"])
            attrs["SubPartIndex"] = str(len(subparts))
            subparts.append(self.structure(depth + 1, subparts))
        elif kind == 4:
            attrs["RID"] = "0x91000002"
            attrs["SubPartIndex"] = str(len(subparts))
            subparts.append(f'<Part Block="{rng.choice(TYPE_NAMES)}" />')
        elif kind == 5:
            attrs["RID"] = rng.choice(["-1", "0X_2_0000_05", " 0x2000005 ", "zz", "0x1_0200_0011", "-0xFDFFFFF7"])
        elif kind == 6:
            attrs["RID"] = "0x91000001"
            attrs["SubPartIndex"] = rng.choice(["-1", "99", "x", "0", " 1 "])
        else:
            attrs["RID"] = "0x02000005"
        if rng.random() < 0.05:
            body = self.member(depth + 1, subparts, ids)
        rendered = " ".join(f'{k}="{escape(v)}"' for k, v in attrs.items())
        return f"<Member {rendered}>{body}</Member>" if body else f"<Member {rendered} />"

    def structure(self, depth: int, subparts: list[str]) -> str:
        members = "".join(self.member(depth, subparts, [51, 52, 53]) for _ in range(self.rng.randrange(1, 4)))
        return f'<Part Kind="Structure"><Payload><Member>{members}</Member></Payload></Part>'

    def source(self, name: str, kind: str) -> str:
        rng = self.rng
        subparts: list[str] = []
        if kind == "BlockSource" and rng.random() < 0.7:
            headers = ""
            for section in rng.sample(["Input", "Output", "Static", "Temp"], rng.randrange(1, 4)):
                members = "".join(self.member(1, subparts, [51, 52, 53, 54]) for _ in range(rng.randrange(1, 4)))
                index = len(subparts)
                subparts.append(f'<Part Kind="{section}Section"><Payload><Member>{members}</Member></Payload></Part>')
                headers += f'<Member ID="{rng.randrange(1, 6)}" Name="{section}" SubPartIndex="{index}" />'
            if rng.random() < 0.3:
                subparts.append(
                    '<Part Kind="ConstantSection"><Payload><Member><Member ID="60" Name="c" RID="0x02000005" /></Member></Payload></Part>'
                )
            root = headers
        else:
            root = "".join(self.member(0, subparts, [51, 52, 53, 54, 55]) for _ in range(rng.randrange(1, 9)))
        return f'<Part Kind="{kind}" Block="{name}"><Payload><Root>{root}</Root></Payload><SubParts>{"".join(subparts)}</SubParts></Part>'

    def interface(self, name: str, kind: str) -> str:
        rng = self.rng
        if kind in ("DBSource", "DataTypeSource", "BlockSource") or rng.random() < 0.5:
            body = self.source(name, kind if kind != "Values" else "DBSource")
        else:
            of = rng.choice(TYPE_NAMES)
            inner_kind = rng.choice(["BlockSource", "DataTypeSource", "BlockSource", "DataTypeSource", "Other", ""])
            inner = self.source(of, inner_kind) if inner_kind else f'<Part Block="{of}" />'
            body = f'<Part Kind="Values" Block="{name}"><SubParts>{inner}</SubParts></Part>'
        extra = rng.choice(["", '<ExternalType Name="Motor" />', "<Part Kind='X' Block='Y' />"])
        return f"<BlockInterface>{body}{extra}</BlockInterface>"

    def path(self) -> str:
        rng = self.rng
        segments = []
        for _ in range(rng.choice([1, 1, 1, 2, 2, 3])):
            segment = str(rng.choice([51, 52, 53, 54, 55, 51, 52, 53, 5, 1, 2, 60, 0, 99]))
            if rng.random() < 0.3:
                segment += rng.choice(["[1]", "[0,2]", "[-1]", "[1,2,3]", "[]", "[x]"])
            segments.append(segment)
        path = ":".join(segments)
        return path if rng.random() < 0.9 else rng.choice(["", "51:", "a", "12345678901"])

    def comments(self, key: str, root: str) -> str:
        rng = self.rng
        out = ""
        for _ in range(rng.randrange(1, 12)):
            entries = "".join(
                f'<DictEntry Language="{rng.choice(LANGUAGES)}">{escape(rng.choice(TEXTS))}</DictEntry>'
                if rng.random() < 0.9
                else rng.choice(["<DictEntry>no language</DictEntry>", '<DictEntry Language="en-US" />'])
                for _ in range(rng.choice([0, 1, 1, 2, 3]))
            )
            value = self.path() if key == "Path" else rng.choice(["1", "2", "3", "7", "x"])
            attribute = f'{key}="{escape(value)}"' if rng.random() < 0.9 else 'UId="5"'
            out += f"<Comment {attribute}>{entries}</Comment>"
        return f'<{root}><Part Kind="Comments">{out}</Part></{root}>'

    def tags(self) -> str:
        rng = self.rng
        idents = ""
        for _ in range(rng.randrange(1, 5)):
            name = rng.choice(["Start", "Stop", "Drive", ""])
            lid = rng.choice(["1", "2", "3", "x", "", "07"])
            udt = rng.choice(
                ["", "<UserDataType>Motor</UserDataType>", "<UserDataType>Pump</UserDataType>", "<SimpleType>Bool</SimpleType>"]
            )
            idents += f'<Ident Name="{name}" LID="{lid}">{udt}</Ident>'
        return f"<IdentContainer>{idents}</IdentContainer>"


def documents(gen: Generator, name: str, class_id: int, area: bool) -> list[tuple[object, str]]:
    rng = gen.rng
    if area:
        docs: list[tuple[object, str]] = [(TAG_INTERFACE, gen.tags()), (TAG_COMMENTS, gen.comments("RefID", "CommentDictionary"))]
    else:
        kind = {Ids.DB_CLASS_RID: rng.choice(["DBSource", "DBSource", "Values"]), Ids.FB_CLASS_RID: "BlockSource"}.get(
            class_id, "DataTypeSource"
        )
        docs = [
            (rng.choice([INTERFACE, INTERFACE, PLAIN_INTERFACE]), gen.interface(name, kind)),
            (rng.choice([LINE_COMMENTS, LINE_COMMENTS, OLD_LINE_COMMENTS]), gen.comments("Path", "InterfaceLineComments")),
        ]
        if rng.random() < 0.2:
            docs.append((LINE_COMMENTS, gen.comments("Path", "InterfaceLineComments")))
        if rng.random() < 0.1:
            docs.append((IDENT_ES, '<IdentES version="1.0" />'))
    if rng.random() < 0.03:  # a corrupt document
        index = rng.randrange(len(docs))
        docs[index] = (docs[index][0], docs[index][1][:-3])
    rng.shuffle(docs)
    return docs


def name_attribute(rng: random.Random, name: str) -> bytes:
    encoded = rng.choice([name.encode("utf-16-be"), name.encode("latin-1", "replace"), name.encode("utf-16-be") + b"\x00\x00"])
    return (
        bytes([ElementID.ATTRIBUTE])
        + encode_uint32_vlq(Ids.OBJECT_VARIABLE_TYPE_NAME)
        + bytes([0x00, DataType.WSTRING])
        + encode_uint32_vlq(len(encoded))
        + encoded
    )


def object_bytes(gen: Generator, rid: int, class_id: int, name: str | None, area: bool) -> bytes:
    rng = gen.rng
    out = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid) + encode_uint32_vlq(class_id) + b"\x00\x00"
    if name is not None:
        out += name_attribute(rng, name)
    blobs = [compress_blob(xml, preset) for preset, xml in documents(gen, name or "", class_id, area)]  # type: ignore[arg-type]
    layout = rng.randrange(3)
    if layout == 0:  # everything in one BLOB, as an S7-1500 sends its interface attribute
        out += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.DATA_INTERFACE_INTERFACE_DESCRIPTION)
        out += encode_pvalue_blob(b"\x00\x01".join(blobs))
    elif layout == 1:  # one attribute per document, the comments as a sparse BLOB array
        for blob in blobs:
            attribute = rng.choice([Ids.DATA_INTERFACE_INTERFACE_DESCRIPTION, Ids.DATA_INTERFACE_LINE_COMMENTS])
            value = (
                encode_pvalue_sparse_blobs([blob]) if attribute == Ids.DATA_INTERFACE_LINE_COMMENTS else encode_pvalue_blob(blob)
            )
            out += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute) + value
    else:  # versions and checksums around each stream, and a repeated attribute (the last wins)
        joined = b"".join(rng.randbytes(4) + blob + rng.randbytes(2) for blob in blobs)
        out += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.DATA_INTERFACE_LINE_COMMENTS) + encode_pvalue_blob(b"junk")
        out += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.DATA_INTERFACE_LINE_COMMENTS) + encode_pvalue_blob(joined)
    if rng.random() < 0.1:
        out += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(9999) + bytes([0x10, DataType.UDINT, 2, 0x81, 0x00, 5])
    return out


def program(rng: random.Random) -> bytes:
    gen = Generator(rng)
    reply = encode_uint64_vlq(0) + rng.choice([b"", b"\x05"])
    reply += (
        bytes([ElementID.START_OF_OBJECT])
        + struct.pack(">I", Ids.NATIVE_THE_PLC_PROGRAM_RID)
        + encode_uint32_vlq(Ids.PLC_PROGRAM_CLASS_RID)
        + b"\x00\x00"
    )
    children: list[bytes] = []
    for _ in range(rng.randrange(1, 9)):
        choice = rng.randrange(8)
        if choice < 3:
            number = rng.randrange(1, 6)
            name = rng.choice([f"DB{number}", "DB_A", "IArea", "Motor"])
            children.append(object_bytes(gen, 0x8A0E0000 | number, Ids.DB_CLASS_RID, name, False))
        elif choice < 5:
            name = rng.choice(TYPE_NAMES)
            class_id = rng.choice([Ids.UDT_CLASS_RID, Ids.FB_CLASS_RID])
            children.append(object_bytes(gen, rng.choice([0x89FD0001, 0x8A120001]) + rng.randrange(5), class_id, name, False))
        elif choice < 7:
            children.append(object_bytes(gen, rng.choice(AREAS), rng.choice([0, 1]), rng.choice([None, "IArea"]), True))
        else:
            children.append(object_bytes(gen, 0x8A130001, rng.choice([Ids.FC_CLASS_RID, Ids.DB_CLASS_RID]), "Calc", False))
    for child in children:  # nest some objects one level deeper, which the walk reaches breadth first
        reply += child
        if rng.random() < 0.2:
            reply += object_bytes(gen, 0x8A0E0009, Ids.DB_CLASS_RID, "Inner", False) + bytes([ElementID.TERMINATING_OBJECT])
        reply += bytes([ElementID.TERMINATING_OBJECT])
    return reply + bytes([ElementID.TERMINATING_OBJECT]) + struct.pack(">I", 0)


def mutations(rng: random.Random, reply: bytes) -> list[bytes]:
    out = [reply, reply]
    cut = rng.randrange(len(reply))
    out.append(reply[:cut])
    broken = bytearray(reply)
    for _ in range(rng.randrange(1, 3)):
        broken[rng.randrange(len(broken))] = rng.randrange(256)
    out.append(bytes(broken))
    return out


def queries(rng: random.Random, comments: Comments) -> list[str]:
    names = list(comments)
    out = names[:20]
    for name in rng.sample(names, min(len(names), 10)):
        out.append(name + "[1]")
        out.append(name.replace("[1]", "[2]"))
        out.append(name.replace(".", "[0].", 1))
        out.append(name.split("[")[0])
    out += ["", "DB1", "nothing[1].x", "IArea.Start"]
    return [q for q in out if "\0" not in q and " " not in q]


def show(comments: Comments, names: list[str]) -> str:
    out = "ok"
    for language in comments.languages_present:
        out += " " + text(language)
    out += " |"
    for name in comments:
        texts = comments._entries[name]
        out += " " + text(name) + "@" + ",".join(f"{text(language)}:{text(value)}" for language, value in texts.items())
    out += " |"
    for name in names:
        found = comments.languages(name)
        out += " " + text(comments.find(name))
        if found:
            out += "@" + ",".join(f"{text(language)}:{text(value)}" for language, value in found.items())
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--cases", type=int, default=300)
    parser.add_argument("oracle")
    arguments = parser.parse_args()
    logging.disable(logging.CRITICAL)
    rng = random.Random(arguments.seed)
    dictionaries = Path(s7commplus.__file__).parent / "zlib_dicts"

    lines: list[str] = []
    expected: list[str] = []
    for _ in range(arguments.cases):
        for reply in mutations(rng, program(rng)):
            max_comments, max_depth = rng.choice([(1_000_000, 64), (1_000_000, 64), (5, 64), (1_000_000, 1), (1_000_000, 0)])
            try:
                comments = collect_comments(reply, max_comments=max_comments, max_depth=max_depth)
            except ValueError:
                lines.append(f"comments {max_comments} {max_depth} {reply.hex()}")
                expected.append("err")
                continue
            if any("\0" in name for name in comments):
                continue  # a block name with a NUL inside: the C API's names end at it
            names = queries(rng, comments)
            hexed = " ".join(name.encode("utf-8").hex() or "=" for name in names)
            lines.append(f"comments {max_comments} {max_depth} {reply.hex()} {hexed}")
            expected.append(show(comments, names))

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
            if failures <= 5:
                at = next((i for i, (a, b) in enumerate(zip(want, got)) if a != b), min(len(want), len(got)))
                print(
                    f"MISMATCH {line[:200]}\n  python ...{want[max(0, at - 150) : at + 150]}\n  c      ...{got[max(0, at - 150) : at + 150]}",
                    file=sys.stderr,
                )
    resolved = sum(1 for want in expected if want != "err")
    named = sum(1 for want in expected if want.count(" |") == 2 and want.split(" |")[1].strip())
    print(f"{len(lines)} cases ({resolved} resolved, {named} with comments), {failures} mismatches")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
