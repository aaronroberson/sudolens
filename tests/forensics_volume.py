"""Synthetic volume builder shared by the forensics tests and the fixture generator.

Everything is created inside a caller-supplied temporary directory. The bytes are
hand-built (an AppleDouble v2 sidecar with an ATTR block, a Spotlight
VolumeConfiguration.plist), so no real volume, user or host data is involved.
"""
from __future__ import annotations

import os
import plistlib
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict

DAY = 86400.0
QUARANTINE = b"0082;6a889aa4;ExampleApp;11111111-2222-3333-4444-555555555555"
PROVENANCE = b"\x00" * 8 + b"0082;6a889aa4;ExampleApp;" + bytes(range(16))


def appledouble(xattrs: Dict[str, bytes]) -> bytes:
    """An AppleDouble v2 file whose Finder Info entry carries an ATTR block."""
    raws = [(name.encode() + b"\x00", xattrs[name]) for name in xattrs]
    # entries sit at even offsets inside the ATTR block, so each is padded to even length
    table_len = sum(11 + len(raw) + (len(raw) + 11) % 2 for raw, _ in raws)
    offset = 36 + table_len
    table = b""
    values = b""
    for raw, value in raws:
        table += struct.pack(">IIHB", offset + len(values), len(value), 0, len(raw)) + raw
        table += b"\x00" * ((len(raw) + 11) % 2)
        values += value
    attr = b"ATTR" + struct.pack(">IIII12xHH", 0, offset + len(values), offset, len(values), 0, len(raws))
    attr += table + values
    finder_info = b"\x00" * 32 + attr
    header = struct.pack(">II16sH", 0x00051607, 0x00020000, b"Mac OS X        ", 1)
    entry = struct.pack(">III", 9, 26 + 12, len(finder_info))
    return header + entry + finder_info


def set_age(path: Path, days: float, now: float) -> None:
    stamp = now - days * DAY
    os.utime(path, (stamp, stamp), follow_symlinks=False)


def build_volume(root: Path, now: float) -> Path:
    """Create a small external-drive-like tree under ``root`` and return it.

    Contents (all names synthetic):
      VIDEO/clip.avi            data file with a paired sidecar (not an orphan)
      VIDEO/._clip.avi          valid AppleDouble carrying quarantine + provenance
      VIDEO/._gone.avi          orphaned sidecar (its data file is missing), 45 days old
      VIDEO/.DS_Store           Finder cache, 2 days old
      notes/readme.txt          plain file
      notes/._readme.txt        invalid (not AppleDouble) sidecar of an existing file
      .Spotlight-V100/VolumeConfiguration.plist, .fseventsd/fseventsd-uuid
    """
    volume = root / "EXAMPLE"
    (volume / "VIDEO").mkdir(parents=True)
    (volume / "notes").mkdir()
    (volume / ".Spotlight-V100").mkdir()
    (volume / ".fseventsd").mkdir()

    (volume / "VIDEO" / "clip.avi").write_bytes(b"RIFF" + b"\x00" * 60)
    (volume / "VIDEO" / "._clip.avi").write_bytes(appledouble({
        "com.apple.quarantine": QUARANTINE,
        "com.apple.provenance": PROVENANCE,
    }))
    (volume / "VIDEO" / "._gone.avi").write_bytes(appledouble({"com.apple.quarantine": QUARANTINE}))
    (volume / "VIDEO" / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1")
    (volume / "notes" / "readme.txt").write_text("hello\n")
    (volume / "notes" / "._readme.txt").write_bytes(b"not an appledouble file")
    (volume / ".Spotlight-V100" / "VolumeConfiguration.plist").write_bytes(plistlib.dumps({
        "ConfigurationCreationVersion": "99A111",
        "ConfigurationCreationDate": datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        "ConfigurationModificationVersion": "99B222",
        "ConfigurationModificationDate": datetime(2026, 2, 3, 4, 5, 6, tzinfo=timezone.utc),
        "ConfigurationVolumeUUID": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "Stores": {"11111111-2222-3333-4444-555555555555": {}},
    }))
    (volume / ".fseventsd" / "fseventsd-uuid").write_text("FFFFFFFF-0000-1111-2222-333333333333\n")

    for entry in sorted(volume.rglob("*"), reverse=True):
        set_age(entry, 1, now)  # a fixed default so listings are reproducible
    set_age(volume / "VIDEO" / "._gone.avi", 45, now)
    set_age(volume / "VIDEO" / ".DS_Store", 2, now)
    return volume
