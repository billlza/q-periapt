#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Extract selected x86-64 recovery frames from an unmodified Rust rlib.

Requires Python 3, pyelftools==0.32, capstone==5.0.7, and GNU c++filt.
The sizes come from compiler-generated .eh_frame CFA rules. Entry instructions
and raw CIE/FDE bytes are retained so the calculation can be checked separately.
"""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile


def archive_members(data):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    cursor = 8
    names = b""
    while cursor < len(data):
        header = data[cursor:cursor + 60]
        if header[58:60] != b"`\n":
            raise ValueError("invalid ar header")
        name = header[:16].decode().strip()
        size = int(header[48:58])
        cursor += 60
        body = data[cursor:cursor + size]
        cursor += size + size % 2
        if name == "//":
            names = body
            continue
        if name.startswith("/") and name[1:].isdigit():
            name = names[int(name[1:]):].split(b"/\n", 1)[0].decode()
        elif name.startswith("#1/"):
            length = int(name[3:])
            name, body = body[:length].decode().rstrip("\x00"), body[length:]
        else:
            name = name.rstrip("/")
        if body.startswith(b"\x7fELF"):
            yield name, body


def selected(name):
    return (
        "::resume_transition" in name and "ManagedAccountRootReplacement" in name
        or "::resume_transition_state" in name
        or "::resume_parent" in name and "AccountRootJournalRecovery" in name
        or any(part in name for part in (
            "::transition_owners", "::retained_transition_owners", "::parent_owners"
        ))
    )


def read_frames(raw):
    rows = []
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    for member, body in archive_members(raw):
        elf = ELFFile(io.BytesIO(body))
        relocation = elf.get_section_by_name(".rela.eh_frame")
        if relocation is None:
            continue
        if elf["e_machine"] != "EM_X86_64":
            raise ValueError("this measurement method requires x86-64 ELF")
        symbols = elf.get_section(relocation["sh_link"])
        locations = {}
        for row in relocation.iter_relocations():
            symbol = symbols.get_symbol(row["r_info_sym"])
            if not isinstance(symbol["st_shndx"], int):
                continue
            section = elf.get_section(symbol["st_shndx"])
            name = symbol.name or section.name.removeprefix(".text.")
            if any(part in name for part in (
                "resume_transition", "resume_parent", "transition_owners", "parent_owners"
            )):
                locations[row["r_offset"]] = (name, section, symbol["st_value"])
        if not locations:
            continue
        eh_frame = elf.get_section_by_name(".eh_frame").data()
        for entry in elf.get_dwarf_info().EH_CFI_entries():
            if not isinstance(entry, FDE) or entry.offset + 8 not in locations:
                continue
            name, section, value = locations[entry.offset + 8]
            table = entry.get_decoded().table
            rules = [row["cfa"] for row in table]
            if not all(rule.reg in (7, 11) and rule.expr is None for rule in rules):
                raise ValueError("unsupported CFA register/expression; inspect instructions")
            # RSP is register 7. LLVM temporarily uses R11 during stack probes,
            # then restores the completed frame's CFA offset relative to RSP.
            # The x86-64 return address occupies eight bytes outside this frame.
            frame = max(rule.offset for rule in rules if rule.reg == 7) - 8
            prologue = []
            for instruction in decoder.disasm(section.data()[value:value + 1024], value):
                prologue.append({
                    "offset": instruction.address - value,
                    "bytes": instruction.bytes.hex(),
                    "instruction": f"{instruction.mnemonic} {instruction.op_str}".strip(),
                })
                if instruction.mnemonic in ("call", "ret") or len(prologue) >= 64:
                    break
            cie = entry.cie
            rows.append({
                "symbol": name,
                "frame_bytes": frame,
                "object": member,
                "object_sha256": hashlib.sha256(body).hexdigest(),
                "cfa_rows": [{"pc": row["pc"], "register": row["cfa"].reg,
                              "offset": row["cfa"].offset} for row in table],
                "cie_record_hex": eh_frame[cie.offset:cie.offset + cie["length"] + 4].hex(),
                "fde_record_hex": eh_frame[entry.offset:entry.offset + entry["length"] + 4].hex(),
                "entry_instructions": prologue,
            })
    names = subprocess.run(
        ["c++filt", "-s", "rust"], input="\n".join(row["symbol"] for row in rows),
        text=True, capture_output=True, check=True,
    ).stdout.splitlines()
    result = []
    for row, name in zip(rows, names):
        if selected(name):
            row["name"] = name
            result.append(row)
    if not result:
        raise ValueError("no selected recovery frames were found")
    return result


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: measure_frames.py INPUT.rlib OUTPUT.json")
    path, output = map(Path, sys.argv[1:])
    raw = path.read_bytes()
    rows = read_frames(raw)
    result = {
        "input_filename": path.name,
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "method": "compiler .eh_frame CFA offsets, RSP based after stack probes, excluding return address",
        "target": "x86_64-unknown-linux-gnu",
        "functions": rows,
    }
    output.write_text(json.dumps(result, indent=2) + "\n")
    for row in rows:
        print(row["frame_bytes"], row["name"])


if __name__ == "__main__":
    main()
