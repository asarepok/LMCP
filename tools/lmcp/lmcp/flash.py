"""Erasing a board's settings storage (the NVS partition) with esptool."""

import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PARTITION_TABLE_OFFSET = 0x8000  # the ESP32 default, used by the Arduino core
PARTITION_TABLE_SIZE = 0xC00
ENTRY_MAGIC = 0x50AA  # bytes AA 50, little-endian like every field
DATA, NVS = 0x01, 0x02


class FlashError(Exception):
    pass


def find_nvs(table):
    """Returns (offset, size) of the NVS partition that Preferences uses: the one
    labelled "nvs", or else the first NVS partition in the partition table image."""
    found = []
    for start in range(0, len(table) - 31, 32):
        magic, kind, subtype, offset, size, label = struct.unpack_from("<HBBII16s", table, start)
        if magic != ENTRY_MAGIC:
            break  # 0xffff ends the table, 0xebeb starts its checksum entry
        if kind == DATA and subtype == NVS:
            found.append((label.split(b"\0", 1)[0], offset, size))
    for label, offset, size in found:
        if label == b"nvs":
            return offset, size
    if found:
        return found[0][1], found[0][2]
    raise FlashError("the board has no settings (NVS) partition, or its partition table is not at "
                     f"0x{PARTITION_TABLE_OFFSET:x}. Nothing was erased.")


def esptool(port, *arguments):
    """Runs esptool. Raises FlashError with its output on failure."""
    command = [sys.executable, "-m", "esptool", "--port", port, *arguments]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        raise FlashError("esptool is not installed: python3 -m pip install esptool") from None
    except subprocess.TimeoutExpired:
        raise FlashError("esptool did not finish within 2 minutes") from None
    if result.returncode != 0:
        output = (result.stdout + result.stderr).strip()
        if "No module named esptool" in output:
            raise FlashError("esptool is not installed: python3 -m pip install esptool")
        last = "\n  ".join(output.splitlines()[-6:])
        raise FlashError(f"esptool failed. Close any Serial Monitor using {port}, or hold BOOT while "
                         f"pressing RESET, then try again.\n  {last}")
    return result.stdout


def erase_settings(port, run=esptool):
    """Erases the NVS partition and restarts the board. Returns (offset, size)."""
    with tempfile.TemporaryDirectory() as directory:
        image = Path(directory) / "partitions.bin"
        run(port, "--after", "no-reset", "read-flash", hex(PARTITION_TABLE_OFFSET), hex(PARTITION_TABLE_SIZE),
            str(image))
        offset, size = find_nvs(image.read_bytes())
    run(port, "erase-region", hex(offset), hex(size))
    return offset, size
