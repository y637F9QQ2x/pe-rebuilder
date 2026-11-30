"""PE/COFF constants (values from the Microsoft PE format specification and winnt.h)
and the hard limits the core enforces on untrusted input."""

from __future__ import annotations

from types import MappingProxyType

# --------------------------------------------------------------- signatures

DOS_SIGNATURE = b"MZ"
NT_SIGNATURE = b"PE\x00\x00"
PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B

# ------------------------------------------------------------ structure sizes

DOS_HEADER_SIZE = 0x40
E_LFANEW_OFFSET = 0x3C
COFF_HEADER_SIZE = 20
SECTION_HEADER_SIZE = 40
DATA_DIRECTORY_SIZE = 8
IMPORT_DESCRIPTOR_SIZE = 20
EXPORT_DIRECTORY_SIZE = 40
DEBUG_DIRECTORY_ENTRY_SIZE = 28
NUMBER_OF_DIRECTORY_ENTRIES = 16

# Offsets inside the optional header.
OPT_MAGIC = 0
OPT_SIZE_OF_CODE = 4
OPT_SIZE_OF_INITIALIZED_DATA = 8
OPT_SIZE_OF_UNINITIALIZED_DATA = 12
OPT_ADDRESS_OF_ENTRY_POINT = 16
OPT_BASE_OF_CODE = 20
OPT_IMAGE_BASE_32 = 28
OPT_IMAGE_BASE_64 = 24
OPT_SECTION_ALIGNMENT = 32
OPT_FILE_ALIGNMENT = 36
OPT_SIZE_OF_IMAGE = 56
OPT_SIZE_OF_HEADERS = 60
OPT_CHECKSUM = 64
OPT_SUBSYSTEM = 68
OPT_DLL_CHARACTERISTICS = 70
OPT_NUMBER_OF_RVA_AND_SIZES_32 = 92
OPT_NUMBER_OF_RVA_AND_SIZES_64 = 108
OPT_DATA_DIRECTORIES_32 = 96
OPT_DATA_DIRECTORIES_64 = 112
OPTIONAL_HEADER_SIZE_32 = OPT_DATA_DIRECTORIES_32 + NUMBER_OF_DIRECTORY_ENTRIES * DATA_DIRECTORY_SIZE
OPTIONAL_HEADER_SIZE_64 = OPT_DATA_DIRECTORIES_64 + NUMBER_OF_DIRECTORY_ENTRIES * DATA_DIRECTORY_SIZE

# ------------------------------------------------------- data directory index

DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_EXCEPTION = 3
DIR_SECURITY = 4
DIR_BASERELOC = 5
DIR_DEBUG = 6
DIR_ARCHITECTURE = 7
DIR_GLOBALPTR = 8
DIR_TLS = 9
DIR_LOAD_CONFIG = 10
DIR_BOUND_IMPORT = 11
DIR_IAT = 12
DIR_DELAY_IMPORT = 13
DIR_COM_DESCRIPTOR = 14

DIRECTORY_NAMES = (
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Security",
    "Base Relocation",
    "Debug",
    "Architecture",
    "Global Pointer",
    "TLS",
    "Load Config",
    "Bound Import",
    "IAT",
    "Delay Import",
    "CLR Runtime",
    "Reserved",
)

# ------------------------------------------------------------------- machines

MACHINE_I386 = 0x014C
MACHINE_AMD64 = 0x8664
MACHINE_ARM = 0x01C0
MACHINE_ARMNT = 0x01C4
MACHINE_ARM64 = 0xAA64

MACHINE_NAMES = MappingProxyType({
    0x0000: "unknown",
    MACHINE_I386: "x86",
    MACHINE_AMD64: "x86-64",
    MACHINE_ARM: "ARM",
    MACHINE_ARMNT: "ARM Thumb-2",
    MACHINE_ARM64: "ARM64",
    0x0200: "IA-64",
})

# ------------------------------------------------------ file characteristics

FILE_RELOCS_STRIPPED = 0x0001
FILE_EXECUTABLE_IMAGE = 0x0002
FILE_LARGE_ADDRESS_AWARE = 0x0020
FILE_32BIT_MACHINE = 0x0100
FILE_DLL = 0x2000

# ------------------------------------------------------- DLL characteristics

DLLCHAR_HIGH_ENTROPY_VA = 0x0020
DLLCHAR_DYNAMIC_BASE = 0x0040
DLLCHAR_FORCE_INTEGRITY = 0x0080
DLLCHAR_NX_COMPAT = 0x0100
DLLCHAR_GUARD_CF = 0x4000

# ---------------------------------------------------- section characteristics

SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_CNT_UNINITIALIZED_DATA = 0x00000080
SCN_MEM_DISCARDABLE = 0x02000000
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

# ------------------------------------------------------------------- imports

ORDINAL_FLAG32 = 0x80000000
ORDINAL_FLAG64 = 0x8000000000000000
MAX_ORDINAL = 0xFFFF
MAX_THUNK_RVA = 0x7FFFFFFF

# ------------------------------------------------------------------- loader

PAGE_SIZE = 0x1000
SECTOR_SIZE = 0x200
IMAGE_BASE_ALIGNMENT = 0x10000
MIN_FILE_ALIGNMENT = 0x200
MAX_FILE_ALIGNMENT = 0x10000
MAX_SECTION_ALIGNMENT = 0x10000000

# ------------------------------------------------- hard limits on input data

MAX_SECTIONS = 1024
MAX_IMAGE_SIZE = 0x20000000
"""Largest image (SizeOfImage) or output file the core will build: 512 MiB."""
MAX_HEADERS_SIZE = 0x100000
MAX_NAME_LENGTH = 4096
"""Longest import/export name accepted (bytes, terminator excluded)."""
MAX_DLL_NAME_LENGTH = 255
MAX_FORWARDER_LENGTH = 1024
MAX_IMPORT_DESCRIPTORS = 4096
MAX_IMPORT_ENTRIES = 0x10000
MAX_EXPORTS = 0x10000
MAX_FORWARDER_DEPTH = 8
MAX_DEBUG_ENTRIES = 64
MAX_IAT_GAP = 64
MAX_MIN_RUN = 1 << 20
