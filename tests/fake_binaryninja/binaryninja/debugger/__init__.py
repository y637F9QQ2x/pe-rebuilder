"""Fake ``binaryninja.debugger``: a ``DebuggerController`` whose state tests set up
with :func:`attach`.  Field names follow ``binaryninja.debugger.debuggercontroller``."""

from __future__ import annotations

from typing import Any, Optional

__all__ = ["DebugMemoryRegion", "DebugModule", "DebugModules", "DebuggerController", "attach", "reset"]


class DebugModule:
    def __init__(self, name: str, short_name: str, address: int, size: int, loaded: bool = True) -> None:
        self.name = name
        self.short_name = short_name
        self.address = address
        self.size = size
        self.loaded = loaded

    def __repr__(self) -> str:
        return f"<DebugModule: {self.short_name}, {self.address:#x}-{self.address + self.size:#x}>"


class DebugMemoryRegion:
    def __init__(self, start: int, size: int, name: str = "", read: bool = True, write: bool = False,
                 execute: bool = False, shared: bool = False) -> None:
        self.start = start
        self.size = size
        self.name = name
        self.read = read
        self.write = write
        self.execute = execute
        self.shared = shared


class DebugModules:
    def __init__(self, modules: list[DebugModule]) -> None:
        self.modules = modules

    def __getitem__(self, index: int) -> DebugModule:
        return self.modules[index]

    def __len__(self) -> int:
        return len(self.modules)

    def __iter__(self):
        return iter(self.modules)


_STATE: dict[int, dict[str, Any]] = {}
created: list[Any] = []


def attach(
    bv: Any,
    *,
    modules: list[DebugModule],
    data: Any = None,
    connected: bool = True,
    ip: int = 0,
    memory_map: Optional[list[DebugMemoryRegion]] = None,
    registers: Optional[dict[str, int]] = None,
    backend: Optional[dict[str, Any]] = None,
) -> None:
    """Make ``DebuggerController(bv)`` report a connected target.  ``backend``
    maps backend commands to their output (an exception is raised)."""
    _STATE[id(bv)] = {
        "modules": list(modules),
        "data": data,
        "connected": connected,
        "ip": ip,
        "memory_map": list(memory_map or []),
        "registers": dict(registers or {}),
        "backend": dict(backend or {}),
    }


def reset() -> None:
    _STATE.clear()
    created.clear()


class DebuggerController:
    def __init__(self, bv: Any) -> None:
        self._bv = bv
        self._state = _STATE.get(
            id(bv),
            {"modules": [], "data": None, "connected": False, "ip": 0, "memory_map": [], "registers": {}, "backend": {}},
        )
        self.backend_commands: list[str] = []
        created.append(bv)

    @property
    def connected(self) -> bool:
        return bool(self._state["connected"])

    @property
    def running(self) -> bool:
        return False

    @property
    def data(self) -> Optional[Any]:
        return self._state["data"] if self._state["data"] is not None else self._bv

    @property
    def modules(self) -> DebugModules:
        return DebugModules(list(self._state["modules"]))

    @property
    def ip(self) -> int:
        return int(self._state["ip"])

    @property
    def memory_map(self) -> list[DebugMemoryRegion]:
        return list(self._state["memory_map"])

    def get_reg_value(self, reg: str) -> int:
        registers = self._state["registers"]
        if reg not in registers:
            raise KeyError(reg)
        return int(registers[reg])

    def execute_backend_command(self, command: str) -> str:
        """Like the real API: the text the backend (DbgEng, LLDB) prints."""
        self.backend_commands.append(command)
        output = self._state.get("backend", {}).get(command, "")
        if isinstance(output, BaseException):
            raise output
        return output
