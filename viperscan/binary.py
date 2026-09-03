from pathlib import Path

import pefile
from elftools.elf.elffile import ELFFile
from macholib.MachO import MachO
from macholib.mach_o import MH_FILETYPE_SHORTNAMES

PACKER_SECTION_NAMES = {
    "upx0",
    "upx1",
    "upx2",
    ".aspack",
    ".adata",
    "mpress1",
    "mpress2",
    ".nsp0",
    ".nsp1",
    ".themida",
    ".vmp0",
    ".vmp1",
}

INTERESTING_IMPORTS = {
    "virtualalloc",
    "virtualprotect",
    "writeprocessmemory",
    "createremotethread",
    "ntcreatethreadex",
    "loadlibrarya",
    "loadlibraryw",
    "getprocaddress",
    "winexec",
    "shellexecutea",
    "urldownloadtofilea",
    "internetopenurl",
}

MACH_FILETYPES = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    6: "MH_DYLIB",
    8: "MH_BUNDLE",
    10: "MH_DSYM",
}

MACH_CPUTYPES = {
    7: "i386",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
}

SUBSYSTEMS = {
    1: "Native",
    2: "Windows GUI",
    3: "Windows CUI",
    9: "Windows CE",
    10: "EFI application",
}


def detect_format(file_path: Path) -> str:
    with file_path.open("rb") as file:
        magic = file.read(4)

    if magic.startswith(b"MZ"):
        return "PE"
    if magic.startswith(b"\x7fELF"):
        return "ELF"
    if magic in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}:
        return "Mach-O"
    if magic in {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"}:
        return "Mach-O FAT"
    if magic.startswith(b"PK"):
        return "ZIP"
    if magic.startswith(b"%PDF"):
        return "PDF"

    return "Unknown"


def analyze_binary(file_path: Path) -> dict | None:
    file_format = detect_format(file_path)

    parsers = {
        "PE": _parse_pe,
        "ELF": _parse_elf,
        "Mach-O": _parse_macho,
        "Mach-O FAT": _parse_macho,
    }

    parser = parsers.get(file_format)
    if parser is None:
        return {"format": file_format}

    try:
        parsed = parser(file_path)
        parsed["format"] = file_format
        return parsed
    except Exception as error:
        return {
            "format": file_format,
            "error": str(error),
        }


def _parse_pe(file_path: Path) -> dict:
    pe = pefile.PE(str(file_path), fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
        ]
    )

    machine = pe.FILE_HEADER.Machine
    architecture = "PE32+" if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else "PE32"
    timestamp = pe.FILE_HEADER.TimeDateStamp
    subsystem = SUBSYSTEMS.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem))

    sections = []
    packed_reasons = []

    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        entropy = section.get_entropy()
        executable = bool(section.Characteristics & 0x20000000)
        sections.append(
            {
                "name": name,
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": round(entropy, 2),
                "executable": executable,
            }
        )

        if name.lower() in PACKER_SECTION_NAMES:
            packed_reasons.append(f"packer section name {name}")
        if executable and entropy >= 7.2:
            packed_reasons.append(f"high entropy executable section {name} ({entropy:.2f})")

    imports = []
    interesting_imports = []

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = _decode_pe_bytes(entry.dll) or "unknown"
            names = []
            for imp in entry.imports[:80]:
                name = _decode_pe_bytes(imp.name)
                if name:
                    names.append(name)
                    if name.lower() in INTERESTING_IMPORTS:
                        interesting_imports.append(f"{dll}!{name}")
            imports.append({"dll": dll, "functions": names[:40], "count": len(entry.imports)})

    pe.close()

    return {
        "architecture": architecture,
        "machine": hex(machine),
        "compile_timestamp": timestamp,
        "subsystem": subsystem,
        "sections": sections,
        "imports": imports[:30],
        "interesting_imports": interesting_imports,
        "possibly_packed": bool(packed_reasons),
        "packed_reasons": packed_reasons,
    }


def _decode_pe_bytes(value: bytes | None) -> str | None:
    if not value:
        return None
    return value.decode("utf-8", errors="replace")


def _parse_elf(file_path: Path) -> dict:
    with file_path.open("rb") as file:
        elf = ELFFile(file)
        header = elf.header

        sections = []
        for section in elf.iter_sections():
            sections.append(
                {
                    "name": section.name,
                    "type": section["sh_type"],
                    "size": section["sh_size"],
                }
            )

        libraries = []
        dynamic = elf.get_section_by_name(".dynamic")
        if dynamic is not None:
            for tag in dynamic.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    libraries.append(tag.needed)

        return {
            "architecture": header["e_machine"],
            "file_type": header["e_type"],
            "entry_point": header["e_entry"],
            "interpreter": _elf_interpreter(elf),
            "libraries": libraries,
            "sections": sections[:40],
        }


def _elf_interpreter(elf: ELFFile) -> str | None:
    section = elf.get_section_by_name(".interp")
    if section is None:
        return None
    return section.data().rstrip(b"\x00").decode("utf-8", errors="replace")


def _parse_macho(file_path: Path) -> dict:
    macho = MachO(str(file_path))
    headers = []

    for header in macho.headers:
        raw = header.header
        dylibs = []
        rpaths = []

        for command, command_data, _data in header.commands:
            if command.cmd in {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB}:
                name = getattr(command_data, "name", None)
                if isinstance(name, bytes):
                    dylibs.append(name.split(b"\x00", 1)[0].decode("utf-8", errors="replace"))
                elif name:
                    dylibs.append(str(name))
            if command.cmd == LC_RPATH:
                path = getattr(command_data, "path", None)
                if isinstance(path, bytes):
                    rpaths.append(path.split(b"\x00", 1)[0].decode("utf-8", errors="replace"))

        cpu = int(getattr(raw, "cputype", 0))
        filetype = int(getattr(raw, "filetype", 0))

        headers.append(
            {
                "cpu": MACH_CPUTYPES.get(cpu, hex(cpu)),
                "filetype": MACH_FILETYPES.get(filetype, str(filetype)),
                "ncmds": int(getattr(raw, "ncmds", 0)),
                "dylibs": dylibs[:40],
                "rpaths": rpaths,
            }
        )

    return {
        "architectures": headers,
    }
