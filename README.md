# PE Rebuilder

Rebuild a loadable PE file from the memory image of a module, with an import
directory reconstructed from its Import Address Table (IAT). The typical use is
dumping an unpacked program: run it under the Binary Ninja debugger until it has
unpacked itself, then write the module back out as a PE file whose imports the
Windows loader can resolve again.

## Installation

Install PE Rebuilder from the Extension Manager (`Plugins > Manage Extensions`,
search for `PE Rebuilder`). To install it by hand, clone or unpack this
repository into the Binary Ninja user plugin folder
(`Plugins > Open Plugin Folder...`) and restart Binary Ninja:

```
git clone https://github.com/y637F9QQ2x/pe-rebuilder
```

Requires Binary Ninja build 10601 or newer with Python 3. There are no Python
dependencies outside the standard library.

## Quick start

All commands are in the *Plugins > PE Rebuilder* menu; they also appear in the
right-click menu of the disassembly and linear views, under *Plugins*. Commands
that do not apply are greyed out: the debugger commands without a connected
debugger, the clear commands when there is nothing to clear, and the commands
that work on the view's module in a view that is neither a PE file nor a Raw
view starting with an MZ header.

### With the debugger (the usual way)

1. Open the packed program, start it under the Binary Ninja debugger and run it
   until it has unpacked itself and reached its original entry point (OEP).
2. Either right-click the OEP and choose *Rebuild PE with Entry Point Here...*,
   or, while the debugger is paused there, choose
   *Rebuild PE with Current IP as Entry Point...*. Save the file. A report opens
   that lists the imports, the entry point and where it came from, and every
   problem found.
3. Optionally run *Save Module Map from Debugger...*, so the same dump can be
   rebuilt later without the debugger.

To rebuild another module of the process (an unpacked DLL), use
*Rebuild Module...*; for a PE image that a loader mapped by hand into memory (no
module entry), use *Rebuild PE at Address...* with the address of its MZ header.
Both ask for the entry point (the header's, the debugger's instruction pointer
when it is inside the image, or an address). *Rebuild PE with Entry Point Here...*
on an address inside such a module or image rebuilds that one, and
*Scan Module IAT...*, *Scan IAT at Address...* and *Scan IAT in Selection*
preview them.

### Without the debugger

A dump written by another tool is rebuilt from a Raw view and a module map:

1. Open the dump as a Raw view (*File > Open with Options...*, view type Raw).
   A memory dump has the memory layout, so Binary Ninja's PE loader, which
   expects a file layout, would map it wrongly.
2. Run *Load Module Map...* with a map of the process the dump came from (see
   below), and *Set Module Base...* if the dump's headers do not record the
   address the module was loaded at. When its relocated pointers show that the
   image was relocated to another address than the ImageBase in its headers (a
   manual mapper that did not update them), that address is used, with a note.
3. Run *Rebuild PE...*.

*Scan IAT* shows what a rebuild would import, without writing anything.

## What it does

1. PE Rebuilder reads the memory image of the module (SizeOfImage bytes). With
   the debugger connected it is read from the debugged process; otherwise the
   open view is used: a dump opened as a Raw view is read from its first byte, any
   other view at its image base. Unreadable pages are replaced by zeros and
   reported. If the headers in memory are damaged (an anti-dump trick), the
   headers of the file on disk are used; data directories a packer wiped in
   memory (Export, Resource, TLS, ...) are filled from the headers on disk when
   they point at data in the image.
2. The imports are decided from five sources:
   * When the import directory in memory survived, its lookup tables
     (`OriginalFirstThunk`) name the function behind every slot they describe,
     including slots a hook or shim redirected, imports by ordinal and API set
     DLL names (`api-ms-win-crt-runtime-l1-1-0.dll`). These names win over the
     slot values. A descriptor whose slots mostly hold other functions is a
     decoy and is ignored; every disagreement is listed in the report.
   * The IAT scan counts every pointer-aligned slot of the sections whose value
     is the address of a function exported by another module as an IAT hit; hits
     separated by at most one slot (the NULL between two DLLs) form a run.
     Forwarded exports are followed (`KERNEL32.HeapAlloc` to
     `NTDLL.RtlAllocateHeap`). When an address belongs to several modules, the
     module of the neighbouring slots wins, then the module with the most
     unambiguous slots in the run, then a public DLL over the implementation
     DLL it forwards to (kernelbase, ntdll, combase, sechost, ucrtbase, win32u,
     ...), so a program that imported `ole32!CoCreateInstance` is rebuilt to
     import it from ole32, not combase.
   * A slot that points to a small redirection stub is traced, up to four hops,
     to the export it leads to. The stub forms decoded are `jmp rel32`,
     `jmp [mem]` (including x64 `jmp [rip+0]; dq target`), `push imm32; ret`,
     `mov reg, imm; jmp reg` and `push reg; ret`. Slots inside and next to IAT
     runs and in the IAT data directory are traced; with the debugger, so are
     slots that point into executable memory that belongs to no module (when
     the debugger reports a memory map). Traced slots are marked in the report.
   * Delay-load IAT slots that the program already bound are reset to their
     delay-load thunks (taken from the unload IAT or found as MSVC
     `lea rax, [slot]; jmp` / `mov eax, slot; jmp` thunks), and the module
     handle variable is cleared, so the DLLs stay optional. A DLL whose bound
     slots cannot be reset is imported normally (setting *Delay-Load Imports*).
   * Import overrides (below) correct, add or drop slots by hand.

   A lone hit (a run of one slot outside the IAT and import directories) is
   usually a global variable holding a function pointer from `GetProcAddress`,
   so it is only imported when code reads it with `call [slot]`, `jmp [slot]`
   or `mov reg, [slot]`. A slot in a code section other than the one holding
   most slots is never imported, because the loader could only fill it if that
   code section were made writable. Every rejected candidate is listed in the
   report with its reason.
3. Run-time state that the image carries is repaired:
   * The base relocation directory is checked for block sizes, pages, entry
     types for the machine, targets inside the image and the sections,
     relocated pointers that point into the image, and coverage of the code. It
     is removed when it would stop the file from loading or does not describe
     the image (setting *Base Relocations*). When the relocated pointers all
     point into the image at another address, the load base is taken to be
     wrong and the directory is kept; the report says
     "the image seems to be loaded at" that address.
   * The load config's `/GS` security cookie is reset to its default so it is
     initialised again.
   * Control Flow Guard check/dispatch pointers that hold addresses of this
     process are pointed at equivalent `ret` / `jmp rax` stubs in the image.
   * TLS callbacks are listed (and can be removed, setting *TLS Callbacks*).
   * Non-zero bytes after a section's VirtualSize are kept.
4. The memory layout becomes a file layout. Raw offsets and sizes are
   recomputed for FileAlignment; SizeOfImage, SizeOfHeaders, the section table
   and the PE checksum are rewritten. Images with a SectionAlignment below the
   page size keep file layout equal to memory layout, as Windows requires.
5. A new import section (`.imports` by default) is written, holding the import
   descriptors, one lookup table per descriptor, the hint/name entries (with the
   real hints from the exporting DLLs) and the DLL names. Each descriptor's
   `FirstThunk` points at the original IAT slots, which the program's code
   refers to; those slots are filled with the lookup values, and the Import and
   IAT data directories point to the new tables. When the slots are spread over
   several data sections, the IAT directory covers the section holding most of
   them and the other ones are made writable.
6. ImageBase becomes the address the module was loaded at; the entry point is
   the header's, the one you picked, or the one remembered for the view (the
   report says which). The Security and Bound Import directories are cleared,
   FORCE_INTEGRITY is cleared because the file is no longer signed, debug
   directory entries get file offsets that match the new layout. The overlay of
   the original file (data after its last section, without the certificate) is
   appended, so installers and self-extracting programs that read their own file
   keep working. The original file is the one the view was opened from, else the
   file the debugger reports for the module (it must have the module's machine
   and SizeOfImage); when no overlay could be appended, the report says why.
   Everything else in the original headers (DOS stub, Rich header, versions,
   stack and heap sizes) is kept.

The written file is parsed back and its import directory is compared with what
was built before the command reports success. If no imports could be rebuilt,
the command asks before writing the file, and the report starts with
**Imports were NOT rebuilt** and the reason.

*Dump Image Without Rebuilding Imports...* only converts the layout and keeps
the import directory found in memory; it puts the lookup values back into the
IAT slots (as they are on disk before binding) and clears binding time stamps.
It handles delay-load slots and module handle variables as *Rebuild PE...* does
(step 2); a delay-loaded DLL whose bound slots cannot be reset is reported,
because its IAT still holds addresses of the dumped process.
It warns about descriptors without `OriginalFirstThunk` (Borland/Delphi, old
linkers), whose IAT then holds addresses the loader cannot read as names.

## Commands

Every command is in the *Plugins > PE Rebuilder* menu:

| Command | What it does |
|---|---|
| Plugins > PE Rebuilder > Rebuild PE... | Dump the module, rebuild its imports and save the PE file. |
| Plugins > PE Rebuilder > Rebuild PE with Entry Point Here... | The same, with the selected address as entry point. The entry point is remembered for later rebuilds of this file once the file was written. On an address inside another module of the process or a PE image mapped by hand, that one is rebuilt (nothing is remembered). |
| Plugins > PE Rebuilder > Rebuild PE with Current IP as Entry Point... | The same, with the debugger's instruction pointer as entry point (remembered too). When the instruction pointer is in another module or image, it asks whether to rebuild that one. |
| Plugins > PE Rebuilder > Rebuild Module... | Pick any module of the debugged process and its entry point, and rebuild it. |
| Plugins > PE Rebuilder > Rebuild PE at Address... | Rebuild the PE image whose MZ header is at an address (process memory with the debugger, otherwise this view), for example one a reflective loader mapped. It asks for the entry point and, without the debugger, for the address the image was loaded at (offering the one its relocated pointers show and the ImageBase in its headers). |
| Plugins > PE Rebuilder > Dump Image Without Rebuilding Imports... | Only the layout conversion; the import directory stays as it is in memory. |
| Plugins > PE Rebuilder > Scan IAT | Show which slots a rebuild would import, from which source, and everything that was rejected or could not be resolved. |
| Plugins > PE Rebuilder > Scan IAT in Selection | The same for the selected range only (a manual IAT); every hit in it is trusted. The module or PE image that contains the selection is scanned. |
| Plugins > PE Rebuilder > Scan Module IAT... / Scan IAT at Address... | Scan IAT for a module of the debugged process or a PE image at an address. |
| Plugins > PE Rebuilder > Save Last Scan as Import Overrides... | Write the last scan's slots (and, for reference, the unresolved ones) as an editable override file; for another module it names that module. |
| Plugins > PE Rebuilder > Load Import Overrides... / Clear Import Overrides | Apply an override file to later rebuilds and scans of the module it names (this view's module when it names none). |
| Plugins > PE Rebuilder > Annotate IAT Slots | Give every slot found an `ImportAddressSymbol` named after its function (ordinals as `<module>_Ordinal_<n>`) and add `IAT: <module>!<function>` to its comment (a comment you wrote is kept). One undo step. |
| Plugins > PE Rebuilder > Set Module Base... / Clear Module Base | Set (or go back to detecting) the address this view's module was loaded at. |
| Plugins > PE Rebuilder > Clear Remembered Entry Point | Forget the entry point picked earlier, so Rebuild PE uses the header's again. |
| Plugins > PE Rebuilder > Load Module Map... / Clear Module Map | Use a module map for export information when no debugger is connected. |
| Plugins > PE Rebuilder > Save Module Map from Debugger... | Save the debugged process's modules and their exports as a module map. |

Reports open in the view they were run from; addresses in them are links that
navigate there. When the view's addresses differ from the process addresses (a
Raw dump, or a static view that is not rebased), both are shown, in every table
and in the plain-text version of the report. Every report
lists its inputs: the module and its load address, where the exports came
from, the API set schema used, and the settings that differ from their
defaults.

## State stored with the file

PE Rebuilder stores a few choices in the database (`.bndb`) of the file, so
they apply to every later run until you clear them:

| Stored | Set by | Cleared by |
|---|---|---|
| Module base | Set Module Base... | Clear Module Base |
| Remembered entry point (an RVA, so it stays valid when the module loads elsewhere) | Rebuild PE with Entry Point Here..., Rebuild PE with Current IP as Entry Point... (only after the file was saved) | Clear Remembered Entry Point |
| Module map (a copy of the file; the DLL files it names are read on each run) | Load Module Map... | Clear Module Map |
| Import overrides (a copy of each file, per module) | Load Import Overrides... | Clear Import Overrides |

With the debugger connected, exports are always read from the process; a loaded
module map is not used until the debugger disconnects. The module base then
selects the module of the process loaded at that address (or a PE image mapped
there by hand). When that is not the view's own module (it has another name,
another address and other headers than the view's file), it is treated like a
module picked with *Rebuild Module...*: the view's file on disk (headers,
directories, overlay), its import overrides, its remembered entry point and its
addresses are not used for it. The remembered entry point applies to the view's
own module only; *Rebuild Module...* and *Rebuild PE at Address...* ignore it.

## Where the export information comes from

* With the debugger connected, the modules reported by the Binary Ninja debugger
  are used and their export directories are read from the process memory. API set
  forwarders (`api-ms-*`, `ext-ms-*`) are resolved with the API set schema of
  the process: `PEB->ApiSetMap`, with the PEB found through the
  `gsbase`/`fsbase` register when the debug adapter exposes it, else through the
  `$peb` pseudo-register of the DbgEng backend (`? @$peb`); else the schema is
  looked for at the start of the process's memory regions (when the debugger
  reports a memory map). Only when none of this finds it, `apisetschema.dll` of
  this computer is used (the report says so; with remote or cross-OS debugging
  it may not match the target), else the usual host DLLs are searched for the
  function name.
* Without the debugger, a *module map* lists the modules, their load addresses and
  either their exports or a path to the DLL file (its export directory is read
  from the file and rebased):

```json
{
  "format": "pe-rebuilder-module-map",
  "version": 3,
  "modules": [
    {"name": "KERNEL32.DLL", "base": "0x7ffb2a3c0000", "size": "0xc2000",
     "path": "C:\\Windows\\System32\\kernel32.dll",
     "exports": {"0x7ffb2a3d1000": ["CreateFileW", "#200"]},
     "forwarded": {"0x7ffb2c051230": "HeapAlloc"},
     "hints": {"CreateFileW": 199, "HeapAlloc": 862}},
    {"name": "helper.dll", "base": "0x10000000", "path": "helper.dll"}
  ]
}
```

`exports` maps absolute addresses to names (`#n` for an ordinal), or to a list
of every name and ordinal the module exports there, the preferred one first;
`forwarded` lists exports of the module that are forwarders, already resolved
to the address of the function they lead to (also a name or a list); `hints`
gives the hint of each export name (its index in the export name table), which
the rebuilt hint/name entries use; `path` is used only when `exports` is absent
(relative paths are relative to the map file; Windows paths such as
`C:\Windows\...` stay absolute on every system; it must name a regular file of at
most 256 MiB); `size` is the module's
SizeOfImage. Version 1 maps (exactly one of `path` and `exports`) and version 2
maps (one name per address, no `hints`) are still read. *Save Module Map from
Debugger...* embeds the exports read from process memory, with their hints and
all their names (setting *Embed Exports in Module Maps*), so the map stays exact
when DLL files on disk are updated, modules were patched in memory or have no
file.
*Load Module Map...* reports DLL files that are missing and modules that
overlap. Network and device paths (`\\server\share\...`, `\\?\UNC\...`,
`\\.\pipe\...`) are not checked, as that can block for a long time; the
message lists them as not checked. *Save Module Map from Debugger...* leaves
out, with a note, a module whose name, path or size a map cannot hold (for
example a name with `:`, such as a DLL loaded from an alternate data stream, or
a name longer than 255 characters).

## Import overrides

```json
{
  "format": "pe-rebuilder-import-overrides",
  "version": 2,
  "module": "unpacked.dll",
  "mode": "merge",
  "slots": {"0x3010": "KERNEL32.dll!CreateFileW", "0x3018": "ws2_32.dll!#23", "0x3020": "drop"},
  "unresolved": {"0x3028": "0x7ff6a0001234"}
}
```

Keys are slot RVAs. `"module!function"` imports the slot from that module,
`"drop"` leaves it out. With `"mode": "merge"` the overrides change what the
analysis found; with `"replace"` only the listed slots are imported (*Save Last
Scan as Import Overrides...* writes `replace` after *Scan IAT in Selection*).
`unresolved` is informational: slots whose value matched no export, to move
into `slots` by hand. `module` (version 2, optional) names the module the
overrides are for when it is not the view's own: a module of the debugged
process, or `image_<address>` for a PE image found at an address. Without it
(and in version 1 files) they are for the view's module. Each module keeps its
own override file; Clear Import Overrides forgets all of them.

## Settings

The settings are in the *PE Rebuilder* group of Binary Ninja's settings.

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `pe_rebuilder.useImportDirectory` | Use the Import Directory in Memory | on | Use the import directory found in memory. |
| `pe_rebuilder.traceStubs` | Trace Redirection Stubs | on | Follow redirection stubs to the export they lead to. |
| `pe_rebuilder.requireCodeReferences` | Isolated Hits Need Code References | on | Import a lone hit only when code reads it. |
| `pe_rebuilder.delayImports` | Delay-Load Imports | `keep` | `keep` delay-loaded DLLs delay-loaded, or `import` them normally. |
| `pe_rebuilder.relocations` | Base Relocations | `auto` | `auto` removes the relocations only when they are unusable; `keep` or `strip` always. Removing them also sets RELOCS_STRIPPED and clears DYNAMIC_BASE. |
| `pe_rebuilder.tlsCallbacks` | TLS Callbacks | `keep` | `keep`, `outside-entry-section` (remove callbacks outside the entry point's section) or `clear`. |
| `pe_rebuilder.resetSecurityCookie` | Reset the Security Cookie | on | Reset the `/GS` cookie to its default value. |
| `pe_rebuilder.restoreCfgPointers` | Restore CFG Pointers | on | Point CFG pointers that hold run-time addresses at stubs in the image. |
| `pe_rebuilder.extendVirtualSize` | Keep Data After VirtualSize | on | Keep non-zero bytes after a section's VirtualSize. |
| `pe_rebuilder.appendOverlay` | Append Overlay | on | Append the overlay of the file on disk. |
| `pe_rebuilder.headerSource` | Header Source | `auto` | `auto` (memory, or disk when damaged), `memory` or `disk`. |
| `pe_rebuilder.fillDirectoriesFromDisk` | Fill Directories from Disk | on | Fill data directories that are empty in memory from the headers on disk. |
| `pe_rebuilder.useApiSetSchema` | Use the API Set Schema | on | Resolve API set forwarders with the API set schema. |
| `pe_rebuilder.embedModuleMapExports` | Embed Exports in Module Maps | on | Store exports in saved module maps instead of only paths. |
| `pe_rebuilder.resolveForwarders` | Resolve Forwarded Exports | on | Follow forwarded exports when attributing IAT slots. |
| `pe_rebuilder.trimTrailingZeros` | Trim Trailing Zeros | off | Drop the zero bytes at the end of each section's file data. |
| `pe_rebuilder.clearDynamicBase` | Clear DYNAMIC_BASE | off | Clear DYNAMIC_BASE so Windows loads the file at the address it was dumped from. |
| `pe_rebuilder.repairHeaders` | Repair Damaged Headers | on | Repair damaged alignments and section tables (sort, merge entries that start at the same address, drop entries at RVA 0, fix sizes), and recover data directories that a NumberOfRvaAndSizes below 16 hides when they lie inside the image. |
| `pe_rebuilder.iatMaxGap` | IAT Maximum Gap | 1 | Slots that may separate two hits of one IAT run. |
| `pe_rebuilder.iatMinRun` | IAT Minimum Run Length | 1 | Runs with fewer resolved slots are ignored. |
| `pe_rebuilder.importSectionName` | Import Section Name | `.imports` | Name of the new import section (1 to 8 Latin-1 characters). |

An invalid setting value falls back to its default, with a note in the log and
in the report.

## Limitations

* Tested with x86 and x64 images (PE32 and PE32+). Other machine types are not
  tested; relocation entry types are only checked for x86 and x64.
* Stub tracing recognises the stub forms listed above. Stubs that execute part
  of the API themselves ("stolen" or virtualised code) are not traced; such
  slots are reported as unresolved and can be fixed with an override file.
* Only the module's own sections are scanned for IAT slots. Stubs in other
  memory are followed, but an IAT that a packer built in memory allocated
  outside the image is not found.
* Following a stub in memory of no module from a slot that lies away from every
  IAT run and outside the IAT directory needs the debugger's memory map.
* Lone hits are checked for code references with a byte-pattern search of the
  code sections, not with disassembly.
* PE Rebuilder keeps or removes the base relocation directory (step 3) and
  never writes new relocation entries. When the directory is removed, the file
  only loads at its ImageBase; for a DLL that address must be free.
* Delay-load slots can only be reset when the unload IAT or MSVC-style thunks
  are present; otherwise the DLL is imported normally.
* CFG pointers are restored with `ret` / `jmp rax` stubs found in the code; when
  none exists, GUARD_CF must stay set so that the loader replaces them.
* Section contents are written as they were in memory, including data the
  program changed while it ran.
* The overlay is taken from the file the view was opened from or the file the
  debugger reports for the module; a dump opened as a Raw view without the
  debugger, and a PE image found at an address, have none.
* The load base of a PE image mapped by hand is inferred from its relocated
  pointers only when it has base relocations and the pointers fit a single
  64 KiB- (or page-) aligned address; otherwise the ImageBase in its headers is
  offered, and another address can be given.
* Only version 6 API set schemas (Windows 10 and later) are read. When the
  debugged process has an older schema (Windows 7: version 2, Windows 8 and
  8.1: version 4), `apisetschema.dll` of this computer is used instead, or API
  set forwarders are resolved by function name. The report names the older
  schema's version when the PEB of the debugged process can be read (through
  the gsbase/fsbase register or the debugger's `$peb`).

## How it is tested

The core (everything except the Binary Ninja glue) is plain Python with no
dependencies and is tested with pytest:

* synthetic PE32 and PE32+ files built by an independent test helper, mapped,
  "packed" (import directory wiped, slots hooked or redirected through stubs,
  delay-load slots bound), rebuilt and parsed back;
* known-answer checksum values produced by `CheckSumMappedFile` (imagehlp.dll),
  and on Windows the live function for random inputs;
* opt-in, on Windows (`PE_REBUILDER_REAL_BINARIES=1`, see below): the real loader
  loads a test DLL, the test dumps it from memory, wipes its imports (or
  redirects every IAT slot to stubs in private memory, or hooks a slot),
  rebuilds it and loads the result, and every IAT slot must hold the address
  `GetProcAddress` returns; system DLL exports parsed from memory are compared
  with `GetProcAddress`; forwarded COM functions are attributed to ole32; the
  API set schema and the checksums of the system DLLs are checked;
* cross-checks of rebuilt synthetic files with
  [pefile](https://github.com/erocarrera/pefile) when it is installed (and, opt-in,
  of system binaries);
* seeded fuzzing (at least 2000 iterations per parser) that only accepts
  PE Rebuilder's own error types on malformed input;
* the PE Rebuilder commands against a fake Binary Ninja API and debugger.

## Prior art

Dumping a module and rebuilding its import directory from the IAT is
long-established practice, made widely known by the tools below. PE Rebuilder
is a modest, independent helper that follows the same ideas inside Binary Ninja
and its debugger, and it covers only part of what these tools do. Sincere
thanks to their authors:

- [Scylla](https://github.com/NtQuery/Scylla) by NtQuery (GPL-3.0; also
  maintained as [x64dbg/Scylla](https://github.com/x64dbg/Scylla)) dumps a
  module of a running process, searches its IAT and rebuilds the import
  directory. It has many features this extension does not, such as support
  for ImpREC plugins.
- ImpREC (Import REConstructor) by MackT (closed-source freeware) is the
  classic Windows import reconstructor. Following a redirected IAT slot through
  small stubs to the function it reaches is the idea its tracers made familiar;
  the tracer here only decodes a few fixed stub forms.
- [pe-sieve](https://github.com/hasherezade/pe-sieve) by hasherezade
  (BSD-2-Clause) finds modified and implanted PE modules in a process and dumps
  them with their imports recovered.
- [Fix stomped imports](https://github.com/nettitude/binja-fix-stomped-imports)
  by LRQA Nettitude (MIT) recovers the imports of a stomped PE header inside
  Binary Ninja from a pasted IAT dump.

This extension works from the module already open in Binary Ninja or its
debugger, finds the IAT by matching sections against export tables, and writes
a new loadable PE file to disk.

No code from these projects is used; this implementation follows the public
[PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
(PE/COFF) documentation. The stubs are decoded from the instruction encodings in
the Intel and AMD architecture manuals, and the API set schema, which Microsoft
does not document, is read with the layout known from public research.
PE Rebuilder is not affiliated with or endorsed by these projects or their
authors.

Thanks also to [pefile](https://github.com/erocarrera/pefile) by Ero Carrera
(MIT): when it is installed, the optional cross-check tests use it as an
independent second opinion on the rebuilt files. It is not bundled, and the
extension does not need it.

## Development

The core in `pe_rebuilder/core/` uses only the Python standard library. The
tests replace Binary Ninja with a stub of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed. CI runs,
on Windows and Linux with Python 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

`coverage report` fails below 90% line and branch coverage of the core.

| Environment variable | Effect |
|---|---|
| `PE_REBUILDER_REAL_BINARIES=1` | Also run the tests that parse the system DLLs of this computer and load DLLs with the Windows loader (Windows only; the results depend on the Windows build). |
| `PE_REBUILDER_PERF=1` | Also check the time budgets of the tests that feed the parsers and reports huge inputs (off by default, because shared CI runners are slow; the work and its results are checked either way). |
| `BN_PYTHON_API=<dir>` | The directory that contains Binary Ninja's `binaryninja/` Python sources, for the fake API conformance test (found automatically in the usual install locations; skipped when there is none). |

The pefile cross-checks run when `pefile` is installed (`python -m pip install pefile`).

## License

`.github/workflows/release.yml` is the release workflow of Vector35's
[sample_plugin](https://github.com/Vector35/sample_plugin) (MIT), copied
unmodified, as its header invites plugin authors to do; with thanks to
Vector35.

MIT, see [LICENSE](LICENSE).
