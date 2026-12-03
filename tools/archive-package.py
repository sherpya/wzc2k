#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Create and verify an XP-compatible ZIP of the files selected by the Makefile."""

import os
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

output = Path(sys.argv[1])
files = sorted(map(Path, sys.argv[2:]), key=lambda f: f.name)
# DOS timestamps in ZIP start in 1980. PE timestamps fit in an unsigned 32-bit field.
epoch = max(315532800, int(os.environ["SOURCE_DATE_EPOCH"]))
timestamp = datetime.fromtimestamp(epoch, UTC).timetuple()[:6]

with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as handle:
    temporary = Path(handle.name)
try:
    with ZipFile(temporary, "w") as archive:
        for path in files:
            entry = ZipInfo(path.name, timestamp)
            entry.create_system = 0  # MS-DOS/FAT attributes for XP's Compressed Folders
            entry.external_attr = 0x20
            archive.writestr(entry, path.read_bytes(), compress_type=ZIP_DEFLATED, compresslevel=9)
    with ZipFile(temporary) as archive:
        if archive.namelist() != [p.name for p in files] or archive.testzip() is not None:
            raise ValueError(f"{output}: ZIP verification failed")
    temporary.chmod(0o644)
    temporary.replace(output)
finally:
    temporary.unlink(missing_ok=True)
print(f"{output}: verified {len(files)} installation files")
