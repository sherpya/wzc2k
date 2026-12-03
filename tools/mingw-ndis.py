#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Prepare the NDIS header used by this build, leaving the installed SDK intact."""

import re
import sys
from pathlib import Path

ddk, output = map(Path, sys.argv[1:])
header = (ddk / "ndis.h").read_text()
public = (ddk.parent / "ntddndis.h").read_text()

# mingw-w64 11 declares this same enumeration in both headers.
if "typedef enum _NDIS_REQUEST_TYPE {" in public:
    header = re.sub(
        r"typedef enum _NDIS_REQUEST_TYPE \{[^}]*\} NDIS_REQUEST_TYPE, \*PNDIS_REQUEST_TYPE;",
        "/* NDIS_REQUEST_TYPE comes from ntddndis.h. */",
        header,
    )

# The WAN receive-complete declaration in some releases is missing a comma.
header = re.sub(
    r"(NdisMWanIndicateReceiveComplete\(\s*IN NDIS_HANDLE\s+MiniportAdapterHandle)(\s+IN )",
    r"\1,\2",
    header,
)
output.write_text(header)
