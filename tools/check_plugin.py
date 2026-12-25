#!/usr/bin/env python3
"""Static checks for the achievement-unlock repository and release folder."""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_ID = "achievement-unlock"
DLL_NAME = "achievement_unlock.dll"
TARGET_TIMESTAMP = 0x6B12A621
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                        r"(?:-[0-9A-Za-z.-]+)?$")
HEX32_RE = re.compile(r"^0[xX][0-9A-Fa-f]{8}$")


class CheckError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


def safe_relative(root: Path, name: str, field: str) -> Path:
    rel = PurePosixPath(name)
    require(bool(name) and not rel.is_absolute(), f"{field}: path must be relative")
    require(all(part not in ("", ".", "..") for part in rel.parts),
            f"{field}: path contains an unsafe component")
    target = root.joinpath(*rel.parts)
    try:
        target.resolve().relative_to(root.resolve())
    except ValueError as exc:
        raise CheckError(f"{field}: path escapes the plugin folder") from exc
    return target


def check_manifest(base: Path) -> dict:
    manifest_path = base / "stl-plugin.json"
    require(manifest_path.is_file(), "missing stl-plugin.json")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CheckError(f"cannot parse stl-plugin.json: {exc}") from exc

    require(isinstance(manifest, dict), "manifest must be a JSON object")
    require(manifest.get("schema") == 2, "manifest schema must be 2")
    require(manifest.get("id") == PLUGIN_ID, f"manifest id must be {PLUGIN_ID}")
    require(isinstance(manifest.get("name"), str) and manifest["name"].strip(),
            "manifest name is required")
    version = manifest.get("version")
    require(isinstance(version, str) and VERSION_RE.fullmatch(version) is not None,
            "manifest version must be a semantic version")
    require(isinstance(manifest.get("description"), str) and
            manifest["description"].strip(), "manifest description is required")
    require(manifest.get("dll") == DLL_NAME, f"manifest dll must be {DLL_NAME}")
    require("seed_files" not in manifest, "seed_files is not used by this plugin")

    game = manifest.get("game")
    require(isinstance(game, dict), "manifest game object is required")
    stamps = game.get("exe_timestamps")
    require(isinstance(stamps, list) and stamps, "game.exe_timestamps is required")
    parsed: list[int] = []
    for stamp in stamps:
        require(isinstance(stamp, str) and HEX32_RE.fullmatch(stamp) is not None,
                "each exe timestamp must be a 32-bit hex string")
        parsed.append(int(stamp, 16))
    require(parsed == [TARGET_TIMESTAMP],
            "this version supports exactly PE timestamp 0x6B12A621")

    load = manifest.get("load")
    require(isinstance(load, dict), "manifest load object is required")
    require(load.get("wait") in ("window", "none", "premain"),
            "load.wait must be window, none, or premain")
    delay = load.get("delay_ms")
    require(isinstance(delay, int) and not isinstance(delay, bool) and delay >= 0,
            "load.delay_ms must be a non-negative integer")

    configs = manifest.get("config")
    require(isinstance(configs, list) and configs, "manifest config list is required")
    defaults: set[str] = set()
    for index, entry in enumerate(configs):
        require(isinstance(entry, dict), f"config[{index}] must be an object")
        name = entry.get("file")
        require(isinstance(name, str) and name.endswith(".ini") and
                "/" not in name and "\\" not in name and name not in (".", ".."),
                f"config[{index}].file must be a simple .ini filename")
        default = entry.get("default")
        require(isinstance(default, str) and default,
                f"config[{index}].default is required")
        default_path = PurePosixPath(default)
        require(len(default_path.parts) == 2 and default_path.parts[0] == "defaults",
                f"config[{index}].default must live under defaults/")
        full_default = safe_relative(base, default, f"config[{index}].default")
        require(full_default.is_file(), f"missing default config: {default}")
        defaults.add(default_path.name)
        require(isinstance(entry.get("title"), str) and entry["title"].strip(),
                f"config[{index}].title is required")
        require(isinstance(entry.get("substitute", False), bool),
                f"config[{index}].substitute must be boolean")

    allowed = {"stl-plugin.json", DLL_NAME, "README.md", "LICENSE", "docs"}
    if base != ROOT / "plugin":
        # A release is the plugin folder itself, with no wrapper directory.
        present = {path.name for path in base.iterdir()}
        require(present == allowed | {"defaults"},
                "release folder contents differ from the expected plugin layout: "
                f"{sorted(present)}")
        defaults_dir = base / "defaults"
        require(defaults_dir.is_dir(), "release is missing defaults/")
        require({path.name for path in defaults_dir.iterdir()} == defaults,
                "release defaults/ must contain exactly the declared default files")
        docs_dir = base / "docs"
        require(docs_dir.is_dir() and
                {path.name for path in docs_dir.iterdir()} ==
                {"IMPLEMENTATION.md"},
                "release docs/ must contain exactly IMPLEMENTATION.md")
        require((docs_dir / "IMPLEMENTATION.md").is_file() and
                (docs_dir / "IMPLEMENTATION.md").stat().st_size > 0,
                "release docs/IMPLEMENTATION.md is missing or empty")
        for name in ("README.md", "LICENSE"):
            path = base / name
            require(path.is_file() and path.stat().st_size > 0,
                    f"release is missing a non-empty {name}")
    return manifest


def check_pe_x64(path: Path) -> None:
    require(path.is_file(), f"missing DLL: {path.name}")
    data = path.read_bytes()
    require(len(data) >= 0x40 and data[:2] == b"MZ", "DLL is not a PE image")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    require(pe_offset + 0x1A <= len(data), "DLL PE header is truncated")
    require(data[pe_offset:pe_offset + 4] == b"PE\0\0", "DLL has no PE signature")
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
    require(machine == 0x8664, "DLL machine is not x64")
    require(magic == 0x20B, "DLL optional header is not PE32+")


def check_source() -> None:
    for name in ("CMakeLists.txt", "LICENSE", "README.md",
                 "docs/IMPLEMENTATION.md",
                 ".github/workflows/build-release.yml",
                 "src/dllmain.cpp", "src/plugin.cpp", "src/config.cpp",
                 "src/patch.cpp", "src/log.cpp",
                 "plugin/stl-plugin.json",
                 "plugin/defaults/achievement_unlock.ini"):
        path = ROOT / name
        require(path.is_file() and path.stat().st_size > 0,
                f"missing source file: {name}")
    for name in ("build", "package", "config", "logs"):
        require(not (ROOT / name).exists(),
                f"runtime/build directory must not be committed: {name}/")
    manifest = check_manifest(ROOT / "plugin")
    cmake_text = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    cmake_version = re.search(
        r"project\(\s*achievement_unlock\s+VERSION\s+([^\s)]+)", cmake_text)
    require(cmake_version is not None and
            cmake_version.group(1) == manifest["version"],
            "CMakeLists.txt project version must match the manifest")
    plugin_text = (ROOT / "src/plugin.cpp").read_text(encoding="utf-8")
    plugin_version = re.search(
        r'constexpr\s+wchar_t\s+kVersion\[\]\s*=\s*L"([^"]+)"', plugin_text)
    require(plugin_version is not None and
            plugin_version.group(1) == manifest["version"],
            "src/plugin.cpp kVersion must match the manifest")
    print(f"OK: source tree, manifest {manifest['id']} {manifest['version']}")


def check_release(directory: Path) -> None:
    require(directory.is_dir(), f"release directory not found: {directory}")
    manifest = check_manifest(directory)
    check_pe_x64(directory / manifest["dll"])
    for entry in manifest["config"]:
        default = safe_relative(directory, entry["default"], "config.default")
        require(default.stat().st_size > 0, f"empty default config: {entry['default']}")
    print(f"OK: release folder {directory} ({manifest['id']} {manifest['version']})")


def check_tag(tag: str, manifest_version: str) -> None:
    normalized = tag[1:] if tag.startswith("v") else tag
    require(normalized == manifest_version,
            f"tag {tag!r} does not match manifest version {manifest_version!r}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="store_true",
                        help="check the repository source layout")
    parser.add_argument("--dir", type=Path,
                        help="check a staged/release plugin folder")
    parser.add_argument("--release", action="store_true",
                        help="require the built DLL and release layout")
    parser.add_argument("--tag", help="release tag; its version must match the manifest")
    args = parser.parse_args(argv)

    try:
        if args.dir is not None:
            require(args.release, "--dir requires --release")
            directory = args.dir.resolve()
            check_release(directory)
            manifest_version = check_manifest(directory)["version"]
        else:
            require(not args.release, "--release requires --dir")
            check_source()
            manifest_version = check_manifest(ROOT / "plugin")["version"]
        if args.tag is not None:
            check_tag(args.tag, manifest_version)
            print(f"OK: tag {args.tag} matches manifest version {manifest_version}")
    except CheckError as exc:
        print(f"check_plugin: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
