"""Load the local Lua script without loading a personal symlink twice."""

from pathlib import Path
import subprocess


def lua_arguments(tshark, scripts):
    result = subprocess.run([tshark, "-G", "plugins"], text=True, capture_output=True, check=True)
    if "Lua: Error" in result.stderr:
        raise RuntimeError(result.stderr)
    loaded = set()
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) >= 4 and fields[2] == "Lua script":
            loaded.add(Path(fields[3]).resolve())
    arguments = []
    for script in scripts:
        if script.resolve() not in loaded:
            arguments.extend(("-X", f"lua_script:{script}"))
    return arguments


def check_lua_errors(result):
    if "Lua: Error" in result.stderr or "Lua Error" in result.stderr or "Lua Error" in result.stdout:
        raise RuntimeError(result.stderr + result.stdout)
