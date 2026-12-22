"""Parse export directories and resolve forwarded exports.

The IAT scanner needs, for every loaded module, the absolute address of each
exported function.  :func:`parse_export_directory` reads one module's export
directory through an :class:`~.space.AddressSpace` (a file, a memory image or a
live process); :func:`build_export_map` merges several modules into the
``{module: {address: name}}`` mapping that :func:`.iat_scan.scan_iat` takes,
following forwarders such as ``KERNEL32.HeapAlloc -> NTDLL.RtlAllocateHeap`` so
that an IAT slot holding the forwarded-to address can still be attributed to the
module the program imported it from.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from typing import Mapping, Optional, Sequence

from .apiset import api_set_key
from .byte_reader import Buffer
from .constants import (
    DIR_EXPORT,
    EXPORT_DIRECTORY_SIZE,
    MAX_DLL_NAME_LENGTH,
    MAX_EXPORTS,
    MAX_FORWARDER_DEPTH,
    MAX_FORWARDER_LENGTH,
    MAX_IMAGE_SIZE,
    MAX_NAME_LENGTH,
    MAX_ORDINAL,
    PAGE_SIZE,
)
from .errors import ParseError
from .models import decode_name, ordinal_name
from .pe_parser import DataDirectory, PEHeader, parse_pe_header
from .space import AddressSpace, CallbackSpace, ReadFunction, RegionSpace

__all__ = [
    "IMPLEMENTATION_HOSTS",
    "ExportIndex",
    "ModuleExports",
    "build_export_index",
    "build_export_map",
    "export_problems",
    "module_key",
    "parse_export_directory",
    "parse_exports",
    "parse_exports_from_memory",
    "resolve_forwarder",
]

_EXPORT_DIRECTORY = struct.Struct("<IIHHIIIIIII")
_EXTENSIONS = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl", ".efi", ".so")
_API_SET_PREFIXES = ("api-ms-", "ext-ms-")
_API_SET_HOSTS = ("kernelbase", "ntdll", "ucrtbase", "kernel32")
IMPLEMENTATION_HOSTS = frozenset(
    {"kernelbase", "ntdll", "combase", "sechost", "ucrtbase", "win32u", "gdi32full", "msvcp_win", "bcryptprimitives"}
)
"""Modules that implement functions which programs normally import through a
public DLL (kernel32, advapi32, ole32, user32, ...) that forwards to them.  When
an IAT slot could belong to either, the public DLL is preferred."""


@dataclass(frozen=True)
class ModuleExports:
    """Exports of one loaded module.

    * ``exports``: absolute address -> preferred name (a name rather than an
      ordinal, then the lexicographically smallest), forwarders excluded.
    * ``symbols``: every label -> absolute address: each name and, for every
      function, its ``"#ordinal"`` form.
    * ``forwarders``: label -> forwarder string such as ``"NTDLL.RtlAllocateHeap"``.
    * ``skipped``: malformed entries that were ignored.
    * ``name_unreadable``: the export directory names a DLL name that could
      not be read (``dll_name`` is then empty).
    * ``size``: SizeOfImage of the module (0 when unknown).
    * ``hints``: name -> index in the export name pointer table (the hint a
      linker writes into an import's hint/name entry).
    * ``resolved``: forwarded exports whose target address is already known
      (absolute address -> name), for example from a module map.
    """

    name: str
    base: int
    exports: dict[int, str] = field(default_factory=dict)
    symbols: dict[str, int] = field(default_factory=dict)
    forwarders: dict[str, str] = field(default_factory=dict)
    dll_name: str = ""
    skipped: int = 0
    size: int = 0
    hints: dict[str, int] = field(default_factory=dict)
    resolved: dict[int, str] = field(default_factory=dict)
    name_unreadable: bool = False


@dataclass(frozen=True)
class ExportIndex:
    """Exports of several modules, ready for an IAT scan.

    * ``exports``: ``{module name: {absolute address: function name}}``.
    * ``forwarded``: per module, the addresses it only exports through a
      forwarder (they belong to another module's code).
    * ``hints``: per module, name -> hint.
    * ``ranges``: ``(start, end, module)`` of every module with a known size.
    * ``aliases``: per module, every label (names and ``"#ordinal"`` forms,
      the preferred first) of each address in ``exports``.
    """

    exports: dict[str, dict[int, str]] = field(default_factory=dict)
    forwarded: dict[str, frozenset[int]] = field(default_factory=dict)
    hints: dict[str, dict[str, int]] = field(default_factory=dict)
    ranges: tuple[tuple[int, int, str], ...] = ()
    aliases: dict[str, dict[int, tuple[str, ...]]] = field(default_factory=dict)

    def names_at(self, module: str, address: int) -> tuple[str, ...]:
        """Every label ``module`` exports at ``address`` (the preferred first)."""
        names = self.aliases.get(module, {}).get(address)
        if names:
            return names
        name = self.exports.get(module, {}).get(address)
        return (name,) if name is not None else ()

    @property
    def export_count(self) -> int:
        return sum(len(mapping) for mapping in self.exports.values())

    def module_at(self, address: int) -> Optional[str]:
        """Name of the module whose image contains ``address``, if known."""
        for start, end, name in self.ranges:
            if start <= address < end:
                return name
        return None


def module_key(name: str) -> str:
    """Case-insensitive identity of a module name: the file name without its
    directory and extension (``C:\\Windows\\System32\\KERNEL32.DLL`` -> ``kernel32``)."""
    base = str(name).replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    for extension in _EXTENSIONS:
        if base.endswith(extension) and len(base) > len(extension):
            return base[: -len(extension)]
    return base


def _rank(name: str) -> tuple[bool, str]:
    return (name.startswith("#"), name)


def _valid_forwarder(text: str) -> bool:
    module, dot, function = text.rpartition(".")
    return bool(dot and module and function) and "\x00" not in text


def parse_export_directory(
    space: AddressSpace,
    base: int,
    directory: DataDirectory,
    *,
    module_name: str = "",
) -> ModuleExports:
    """Parse the export directory described by ``directory`` (RVA and size).

    ``base`` is the module's load address; returned addresses are ``base + RVA``.
    A missing directory yields no exports.  A malformed directory header or
    function/name tables raise :class:`ParseError`; individual malformed names
    or forwarders are skipped and counted in ``skipped``.
    """
    if not isinstance(base, int) or not 0 <= base < 1 << 64:
        raise ParseError("module base must be a 64-bit unsigned integer")
    if not directory.is_present:
        return ModuleExports(name=module_name, base=base)
    rva, size = directory.rva, directory.size
    (
        _characteristics,
        _timestamp,
        _major,
        _minor,
        name_rva,
        ordinal_base,
        function_count,
        name_count,
        functions_rva,
        names_rva,
        ordinals_rva,
    ) = _EXPORT_DIRECTORY.unpack(space.read(rva, EXPORT_DIRECTORY_SIZE))
    if function_count > MAX_EXPORTS or name_count > MAX_EXPORTS:
        raise ParseError(
            f"export directory lists {function_count} functions and {name_count} names; "
            f"the limit is {MAX_EXPORTS}"
        )
    functions: tuple[int, ...] = ()
    names: tuple[int, ...] = ()
    ordinals: tuple[int, ...] = ()
    if function_count:
        functions = struct.unpack(f"<{function_count}I", space.read(functions_rva, 4 * function_count))
    if name_count:
        names = struct.unpack(f"<{name_count}I", space.read(names_rva, 4 * name_count))
        ordinals = struct.unpack(f"<{name_count}H", space.read(ordinals_rva, 2 * name_count))

    dll_name = ""
    name_unreadable = False
    if name_rva:
        try:
            dll_name = decode_name(space.cstring(name_rva, MAX_DLL_NAME_LENGTH))
        except ParseError:
            dll_name = ""
            name_unreadable = True

    skipped = 0
    names_by_index: dict[int, set[str]] = {}
    hints: dict[str, int] = {}
    for position, (name_pointer, index) in enumerate(zip(names, ordinals)):
        if index >= function_count:
            skipped += 1
            continue
        try:
            raw = space.cstring(name_pointer, MAX_NAME_LENGTH)
        except ParseError:
            skipped += 1
            continue
        if not raw:
            skipped += 1
            continue
        label = decode_name(raw)
        names_by_index.setdefault(index, set()).add(label)
        hints.setdefault(label, min(position, 0xFFFF))

    exports: dict[int, str] = {}
    symbols: dict[str, int] = {}
    forwarders: dict[str, str] = {}
    directory_end = rva + size
    for index, function_rva in enumerate(functions):
        if function_rva == 0:
            continue
        labels = sorted(names_by_index.get(index, ()))
        ordinal = ordinal_base + index
        ordinal_label = ordinal_name(ordinal) if ordinal <= MAX_ORDINAL else None
        all_labels = labels + ([ordinal_label] if ordinal_label else [])
        if not all_labels:
            skipped += 1
            continue
        if rva <= function_rva < directory_end:
            try:
                target = decode_name(space.cstring(function_rva, MAX_FORWARDER_LENGTH))
            except ParseError:
                skipped += 1
                continue
            if not _valid_forwarder(target):
                skipped += 1
                continue
            for label in all_labels:
                forwarders[label] = target
            continue
        address = base + function_rva
        if address >= 1 << 64:
            skipped += 1
            continue
        for label in all_labels:
            symbols[label] = address
        preferred = all_labels[0]
        current = exports.get(address)
        if current is None or _rank(preferred) < _rank(current):
            exports[address] = preferred
    return ModuleExports(
        name=module_name or dll_name,
        base=base,
        exports=exports,
        symbols=symbols,
        forwarders=forwarders,
        dll_name=dll_name,
        skipped=skipped,
        hints=hints,
        name_unreadable=name_unreadable,
    )


def export_problems(modules: Sequence[ModuleExports]) -> list[str]:
    """One note per module whose export directory had malformed entries
    (:attr:`ModuleExports.skipped`) or an unreadable DLL name."""
    notes = []
    for module in modules:
        label = module.name or f"the module at {module.base:#x}"
        if module.skipped:
            notes.append(
                f"at least {module.skipped} malformed export entr{'y' if module.skipped == 1 else 'ies'} of "
                f"{label} {'was' if module.skipped == 1 else 'were'} ignored; IAT slots that hold them may be "
                "named by ordinal or not matched"
            )
        if module.name_unreadable:
            notes.append(f"the DLL name in the export directory of {label} could not be read")
    return notes


def parse_exports(
    data: Buffer,
    *,
    base: Optional[int] = None,
    mapped: bool = False,
    module_name: str = "",
    header: Optional[PEHeader] = None,
) -> ModuleExports:
    """Exports of a module given as a file (``mapped=False``) or memory image.

    ``base`` defaults to the header's ImageBase; pass the address the module was
    loaded at to get the addresses a process would see.
    """
    if header is None:
        header = parse_pe_header(data)
    if base is None:
        base = header.image_base
    space = RegionSpace.for_mapped(data) if mapped else RegionSpace.for_file(data, header)
    module = parse_export_directory(space, base, header.directory(DIR_EXPORT), module_name=module_name)
    return replace(module, size=header.size_of_image)


def parse_exports_from_memory(
    read_fn: ReadFunction,
    base: int,
    *,
    module_name: str = "",
    size_limit: int = MAX_IMAGE_SIZE,
) -> ModuleExports:
    """Exports of a module loaded at ``base``, read through ``read_fn(address, size)``."""
    space = CallbackSpace(read_fn, base, size_limit=size_limit)
    head = space.read_prefix(0, min(PAGE_SIZE, size_limit))
    try:
        header = parse_pe_header(head)
    except ParseError as first_error:
        # Headers larger than one page are rare but legal.
        longer = space.read_prefix(0, min(16 * PAGE_SIZE, size_limit))
        if len(longer) <= len(head):
            raise
        try:
            header = parse_pe_header(longer)
        except ParseError:
            raise first_error from None
    module = parse_export_directory(space, base, header.directory(DIR_EXPORT), module_name=module_name)
    return replace(module, size=min(header.size_of_image, size_limit))


def _host_candidates(modules_by_key: dict[str, ModuleExports]) -> list[ModuleExports]:
    preferred = [modules_by_key[key] for key in _API_SET_HOSTS if key in modules_by_key]
    others = [modules_by_key[key] for key in sorted(modules_by_key) if key not in _API_SET_HOSTS]
    return preferred + others


def resolve_forwarder(
    target: str,
    modules_by_key: dict[str, ModuleExports],
    *,
    max_depth: int = MAX_FORWARDER_DEPTH,
    api_sets: Optional[Mapping[str, str]] = None,
) -> Optional[int]:
    """Address a forwarder string such as ``"NTDLL.RtlAllocateHeap"`` resolves to.

    ``modules_by_key`` maps :func:`module_key` values to modules.  Chains of
    forwarders are followed up to ``max_depth`` steps; loops, missing modules and
    missing functions yield None.  API set names (``api-ms-*``, ``ext-ms-*``) are
    resolved through ``api_sets`` (see :func:`.apiset.parse_api_set_schema`)
    when it names a loaded host; otherwise heuristically, by looking the
    function up in the usual host DLLs (kernelbase, ntdll, ucrtbase, kernel32)
    and then in every other module.
    """
    seen: set[str] = set()
    current = target
    for _ in range(max(1, max_depth)):
        if current in seen:
            return None
        seen.add(current)
        module_part, dot, function = current.rpartition(".")
        if not dot or not module_part or not function:
            return None
        key = module_key(module_part)
        module = modules_by_key.get(key)
        if module is None and api_sets and key.startswith(_API_SET_PREFIXES):
            host = api_sets.get(api_set_key(key))
            if host:
                module = modules_by_key.get(module_key(host))
                back = module.forwarders.get(function, "") if module is not None and function not in module.symbols else ""
                if back.rpartition(".")[2] == function and api_set_key(back.rpartition(".")[0]) == api_set_key(key):
                    module = None  # the host forwards back to this contract (kernel32): use the usual hosts
        if module is not None:
            candidates = [module]
        elif key.startswith(_API_SET_PREFIXES):
            candidates = _host_candidates(modules_by_key)
        else:
            return None
        next_target = None
        for candidate in candidates:
            address = candidate.symbols.get(function)
            if address is not None:
                return address
            if next_target is None and function in candidate.forwarders:
                next_target = candidate.forwarders[function]
                if module is not None:
                    break
        if next_target is None:
            return None
        current = next_target
    return None


def build_export_index(
    modules: Sequence[ModuleExports],
    *,
    resolve_forwarders: bool = True,
    max_depth: int = MAX_FORWARDER_DEPTH,
    api_sets: Optional[Mapping[str, str]] = None,
) -> ExportIndex:
    """Merge modules into an :class:`ExportIndex`.

    With ``resolve_forwarders`` every forwarder that resolves to an address is
    added to the forwarding module under its own name (a module's direct
    exports win over its resolved forwarders) and recorded in
    ``ExportIndex.forwarded``.  Forwarders the caller already resolved
    (:attr:`ModuleExports.resolved`) are added the same way.  Output depends
    only on the input contents, not on dictionary order.
    """
    modules_by_key: dict[str, ModuleExports] = {}
    for module in modules:
        for key in (module_key(module.name), module_key(module.dll_name) if module.dll_name else ""):
            if key:
                modules_by_key.setdefault(key, module)
    result: dict[str, dict[int, str]] = {}
    forwarded: dict[str, set[int]] = {}
    hints: dict[str, dict[str, int]] = {}
    ranges: list[tuple[int, int, str]] = []
    labels: dict[str, dict[int, set[str]]] = {}
    for module in modules:
        mapping = result.setdefault(module.name, {})
        module_labels = labels.setdefault(module.name, {})
        for label, address in module.symbols.items():
            module_labels.setdefault(address, set()).add(label)
        module_hints = hints.setdefault(module.name, {})
        for label in sorted(module.hints):
            module_hints.setdefault(label, module.hints[label])
        if module.size > 0:
            ranges.append((module.base, module.base + module.size, module.name))
        direct = set(module.exports)
        for address, name in module.exports.items():
            current = mapping.get(address)
            if current is None or _rank(name) < _rank(current):
                mapping[address] = name
        resolved: dict[int, str] = {}
        for address, label in module.resolved.items():
            if address in direct:
                continue
            module_labels.setdefault(address, set()).add(label)
            current = resolved.get(address)
            if current is None or _rank(label) < _rank(current):
                resolved[address] = label
        if resolve_forwarders:
            for label in sorted(module.forwarders):
                address = resolve_forwarder(
                    module.forwarders[label], modules_by_key, max_depth=max_depth, api_sets=api_sets
                )
                if address is None or address in direct:
                    continue
                module_labels.setdefault(address, set()).add(label)
                current = resolved.get(address)
                if current is None or _rank(label) < _rank(current):
                    resolved[address] = label
        for address, label in resolved.items():
            current = mapping.get(address)
            if current is None or _rank(label) < _rank(current):
                mapping[address] = label
            forwarded.setdefault(module.name, set()).add(address)
    aliases: dict[str, dict[int, tuple[str, ...]]] = {}
    for name, mapping in result.items():
        module_aliases = aliases.setdefault(name, {})
        for address, preferred in mapping.items():
            others = labels.get(name, {}).get(address, set()) - {preferred}
            module_aliases[address] = (preferred,) + tuple(sorted(others, key=_rank))
    return ExportIndex(
        exports=result,
        forwarded={name: frozenset(addresses) for name, addresses in sorted(forwarded.items())},
        hints=hints,
        ranges=tuple(sorted(ranges)),
        aliases=aliases,
    )


def build_export_map(
    modules: Sequence[ModuleExports],
    *,
    resolve_forwarders: bool = True,
    max_depth: int = MAX_FORWARDER_DEPTH,
    api_sets: Optional[Mapping[str, str]] = None,
) -> dict[str, dict[int, str]]:
    """Merge modules into ``{module name: {address: function name}}``: the
    ``exports`` of :func:`build_export_index`."""
    return build_export_index(
        modules, resolve_forwarders=resolve_forwarders, max_depth=max_depth, api_sets=api_sets
    ).exports
