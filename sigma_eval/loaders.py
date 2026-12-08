"""Log ingestion and normalization for JSON, JSONL, Windows EVTX, and live process telemetry."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterator


def normalize_event(raw: dict[str, Any]) -> dict[str, Any]:
    """Flatten common nested Windows/Sysmon/ECS event envelopes into Sigma-friendly top-level keys.

    Preserves all existing top-level keys and lifts nested keys from structures like:
    - Event.System / Event.EventData (Windows EVTX / Sysmon XML-to-JSON)
    - winlog.event_data / process (Elastic ECS / Winlogbeat)
    - EventData / System (flat wrappers)
    """
    normalized: dict[str, Any] = dict(raw)

    def _merge_mapping(mapping: Any) -> None:
        if isinstance(mapping, dict):
            for k, v in mapping.items():
                if k not in normalized or normalized[k] is None:
                    normalized[k] = v

    # Handle {"Event": {"System": {...}, "EventData": {...}}}
    event_node = raw.get("Event")
    if isinstance(event_node, dict):
        _merge_mapping(event_node.get("System"))
        _merge_mapping(event_node.get("EventData"))
        _merge_mapping(event_node.get("UserData"))

    # Handle direct {"System": {...}, "EventData": {...}}
    _merge_mapping(raw.get("System"))
    _merge_mapping(raw.get("EventData"))

    # Handle Elastic/Winlogbeat style {"winlog": {"event_data": {...}, "event_id": ...}}
    winlog = raw.get("winlog")
    if isinstance(winlog, dict):
        if "event_id" in winlog and "EventID" not in normalized:
            normalized["EventID"] = winlog["event_id"]
        _merge_mapping(winlog.get("event_data"))

    # Normalize common aliases for process creation telemetry
    aliases = {
        "image": "Image",
        "command_line": "CommandLine",
        "commandline": "CommandLine",
        "parent_image": "ParentImage",
        "parent_command_line": "ParentCommandLine",
        "original_file_name": "OriginalFileName",
        "event_id": "EventID",
        "destination_ip": "DestinationIp",
        "source_ip": "SourceIp",
        "destination_port": "DestinationPort",
    }
    for src_key, dst_key in aliases.items():
        if src_key in normalized and dst_key not in normalized:
            normalized[dst_key] = normalized[src_key]

    return normalized


def iter_json_events(path: str | Path) -> Iterator[dict[str, Any]]:
    """Stream normalized events from a JSON (object/array) or JSONL/NDJSON file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8-sig").strip()
    if not text:
        return

    # Try full JSON parse first (handles single object, JSON array, or {"events": [...]})
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None

    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict):
                yield normalize_event(item)
        return

    if isinstance(parsed, dict):
        if "events" in parsed and isinstance(parsed["events"], list):
            for item in parsed["events"]:
                if isinstance(item, dict):
                    yield normalize_event(item)
            return
        yield normalize_event(parsed)
        return

    # Fallback: newline-delimited JSON (JSONL / NDJSON)
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_no} of {file_path}: {exc}") from exc
        if isinstance(obj, dict):
            yield normalize_event(obj)


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_evtx_xml(xml_str: str) -> dict[str, Any]:
    """Parse a Windows Event Log XML record into a normalized Sigma field dictionary."""
    root = ET.fromstring(xml_str)
    record: dict[str, Any] = {}

    for child in root:
        section = _strip_xml_ns(child.tag)
        if section == "System":
            for elem in child:
                name = _strip_xml_ns(elem.tag)
                if name == "Provider" and "Name" in elem.attrib:
                    record["Provider"] = elem.attrib["Name"]
                elif name == "TimeCreated" and "SystemTime" in elem.attrib:
                    record["UtcTime"] = elem.attrib["SystemTime"]
                elif name == "EventID":
                    text = (elem.text or "").strip()
                    record["EventID"] = int(text) if text.isdigit() else text
                elif elem.text and elem.text.strip():
                    record[name] = elem.text.strip()
        elif section == "EventData":
            for idx, data_elem in enumerate(child):
                data_name = data_elem.attrib.get("Name") or f"Data_{idx}"
                record[data_name] = (data_elem.text or "").strip()

    return normalize_event(record)


def iter_evtx_events(path: str | Path) -> Iterator[dict[str, Any]]:
    """Stream normalized events from a binary Windows .evtx file using python-evtx."""
    try:
        import Evtx.Evtx as evtx  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "EVTX support requires 'python-evtx'. Install it with: pip install python-evtx"
        ) from exc

    file_path = Path(path)
    with evtx.Evtx(str(file_path)) as log:
        for record in log.records():
            xml_str = record.xml()
            yield parse_evtx_xml(xml_str)


def iter_log_events(path: str | Path) -> Iterator[dict[str, Any]]:
    """Auto-detect log format (.evtx vs .json/.jsonl/.ndjson) and yield normalized events."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Log file does not exist: {file_path}")
    if file_path.suffix.lower() == ".evtx":
        yield from iter_evtx_events(file_path)
    else:
        yield from iter_json_events(file_path)


def collect_live_process_telemetry() -> list[dict[str, Any]]:
    """Capture a snapshot of currently running local processes formatted as Sigma process_creation events.

    On Windows, uses PowerShell `Get-CimInstance Win32_Process` to collect Image,
    CommandLine, ProcessId, ParentProcessId, and resolved ParentImage.
    On Linux/macOS, falls back to `ps`.
    """
    system = platform.system().lower()
    if system == "windows":
        ps_script = (
            "Get-CimInstance Win32_Process | "
            "Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate | "
            "ConvertTo-Json -Compress"
        )
        shell_exe = "pwsh" if _which("pwsh") else "powershell"
        proc = subprocess.run(
            [shell_exe, "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        raw_out = proc.stdout.strip()
        if not raw_out:
            return []
        items = json.loads(raw_out)
        if isinstance(items, dict):
            items = [items]

        pid_to_image: dict[int, str] = {}
        for item in items:
            pid = item.get("ProcessId")
            img = item.get("ExecutablePath") or item.get("Name") or ""
            if pid is not None:
                pid_to_image[int(pid)] = str(img)

        events: list[dict[str, Any]] = []
        for item in items:
            pid = item.get("ProcessId")
            ppid = item.get("ParentProcessId")
            image = item.get("ExecutablePath") or item.get("Name") or ""
            events.append(
                normalize_event(
                    {
                        "EventID": 1,
                        "ProcessId": pid,
                        "ParentProcessId": ppid,
                        "Image": image,
                        "OriginalFileName": item.get("Name") or "",
                        "CommandLine": item.get("CommandLine") or "",
                        "ParentImage": pid_to_image.get(int(ppid), "") if ppid is not None else "",
                        "UtcTime": str(item.get("CreationDate") or ""),
                        "Computer": platform.node(),
                    }
                )
            )
        return events

    # POSIX fallback (Linux/macOS)
    proc = subprocess.run(
        ["ps", "-eo", "pid=,ppid=,user=,comm=,args="],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    rows: list[tuple[int, int, str, str, str]] = []
    pid_map: dict[int, str] = {}
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 5:
            continue
        pid, ppid, user, comm, args = int(parts[0]), int(parts[1]), parts[2], parts[3], parts[4]
        rows.append((pid, ppid, user, comm, args))
        pid_map[pid] = comm

    events = []
    for pid, ppid, user, comm, args in rows:
        events.append(
            normalize_event(
                {
                    "EventID": 1,
                    "ProcessId": pid,
                    "ParentProcessId": ppid,
                    "User": user,
                    "Image": comm,
                    "CommandLine": args,
                    "ParentImage": pid_map.get(ppid, ""),
                    "Computer": platform.node(),
                }
            )
        )
    return events


def _which(cmd: str) -> str | None:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        for ext in ("", ".exe", ".cmd", ".bat"):
            candidate = Path(directory) / f"{cmd}{ext}"
            if candidate.is_file():
                return str(candidate)
    return None
