#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the architecture, loader ABI and SP4 imports of packaged images."""

import os
import sys
from pathlib import Path

import pefile

allowed = set(Path(__file__).with_name("sp4-imports.txt").read_text().splitlines())
for path in map(Path, sys.argv[1:]):
    with pefile.PE(str(path)) as pe:
        opt = pe.OPTIONAL_HEADER
        expected = 1 if path.suffix == ".sys" else 2 if path.name == "wzc2ktray.exe" else 3
        if (
            pe.FILE_HEADER.Machine != 0x14C
            or opt.Magic != 0x10B
            or opt.Subsystem != expected
            or (opt.MajorSubsystemVersion, opt.MinorSubsystemVersion) != (5, 0)
            or (opt.MajorOperatingSystemVersion, opt.MinorOperatingSystemVersion) != (5, 0)
            or not opt.AddressOfEntryPoint
            or not opt.DATA_DIRECTORY[5].Size
            or opt.CheckSum != pe.generate_checksum()
            or pe.FILE_HEADER.TimeDateStamp != int(os.environ["SOURCE_DATE_EPOCH"])
        ):
            sys.exit(f"{path}: invalid PE header for Windows 2000 SP4")
        for module in pe.DIRECTORY_ENTRY_IMPORT:
            for symbol in module.imports:
                name = symbol.name.decode("ascii") if symbol.name else f"#{symbol.ordinal}"
                entry = f"{module.dll.decode('ascii').lower()} {name}"
                if entry not in allowed:
                    sys.exit(f"{path}: import outside verified SP4 exports: {entry}")
    print(f"{path}: verified x86 PE 5.0 and SP4 imports")
