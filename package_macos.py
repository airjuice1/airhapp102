import argparse
import plistlib
import stat
import struct
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parent
BUNDLE = "airhapp102.app/Contents"
PLIST = {
    "CFBundleIdentifier": "com.github.airjuice1.airhapp102",
    "CFBundleName": "airhapp102",
    "CFBundleExecutable": "airhapp102",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": "0.1",
    "CFBundleVersion": "1",
    "LSMinimumSystemVersion": "10.14.6",
    "NSHighResolutionCapable": True,
}


def deployment_target(binary):
    magic, cpu, _, kind, commands, size, _, _ = struct.unpack_from("<8I", binary)
    if (magic, cpu, kind) != (0xFEEDFACF, 0x01000007, 2):
        raise ValueError("Ожидается исполняемый файл Mach-O x86_64.")
    offset = 32
    for _ in range(commands):
        command, length = struct.unpack_from("<II", binary, offset)
        if length < 8 or offset + length > 32 + size:
            raise ValueError("Повреждён заголовок Mach-O.")
        if command in (0x24, 0x32):
            index = offset + (12 if command == 0x32 else 8)
            version, = struct.unpack_from("<I", binary, index)
            return version >> 16, (version >> 8) & 0xff, version & 0xff
        offset += length
    raise ValueError("В Mach-O не указана минимальная версия macOS.")


def write_file(archive, name, data, executable=False):
    info = ZipInfo(name)
    info.create_system = 3
    permissions = 0o755 if executable else 0o644
    info.external_attr = (stat.S_IFREG | permissions) << 16
    archive.writestr(info, data, compress_type=ZIP_DEFLATED)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("xray", type=Path)
    parser.add_argument("license", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--native", type=Path, help="Исполняемый файл AppKit для x86_64.")
    args = parser.parse_args()

    binary = args.xray.read_bytes()
    target = deployment_target(binary)
    if target > (10, 14, 6):
        parser.error(f"Ядро требует macOS {'.'.join(map(str, target))}.")
    if args.native:
        launcher = args.native.read_bytes()
        ui_target = deployment_target(launcher)
        if ui_target > (10, 14, 6):
            parser.error(f"Интерфейс требует macOS {'.'.join(map(str, ui_target))}.")
    else:
        launcher = (ROOT / "launch-macos.sh").read_text(encoding="utf-8").encode("utf-8")

    with ZipFile(args.output, "w") as archive:
        write_file(archive, "README.md", (ROOT / "README.md").read_bytes())
        plist = {**PLIST, "CFBundleShortVersionString": "1.3.0", "CFBundleVersion": "5"} if args.native else PLIST
        write_file(archive, f"{BUNDLE}/Info.plist", plistlib.dumps(plist))
        write_file(archive, f"{BUNDLE}/MacOS/{PLIST['CFBundleExecutable']}", launcher, executable=True)
        if not args.native:
            for name in ("client.py", "proxy_profile.py"):
                write_file(archive, f"{BUNDLE}/Resources/{name}", (ROOT / name).read_bytes())
        write_file(archive, f"{BUNDLE}/Resources/xray", binary, executable=True)
        write_file(archive, f"{BUNDLE}/Resources/Xray-LICENSE", args.license.read_bytes())
    print(f"{args.output} · Mach-O x86_64, macOS {'.'.join(map(str, target))}")


if __name__ == "__main__":
    main()
