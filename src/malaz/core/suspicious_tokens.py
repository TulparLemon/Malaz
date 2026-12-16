"""Canonical command/LOLBin vocabulary for text, script, and binary string checks.

One source of truth: the generic text heuristics, executable script heuristics,
and PE string stage share their canonical token sets here (Spec 019 / DET-004).
"""

from __future__ import annotations

# Kept to high-signal tokens to limit false positives. Ordered for stable
# report output; matching is case-insensitive at the call sites.
SUSPICIOUS_COMMAND_TOKENS: tuple[str, ...] = (
    "powershell",
    "cmd.exe",
    "cmd /c",
    "wscript",
    "cscript",
    "mshta",
    "regsvr32",
    "rundll32",
    "certutil",
    "bitsadmin",
    "wmic",
    "schtasks",
    "wevtutil",
    "net user",
    "net localgroup",
    "add-mppreference",
    "set-mppreference",
    "-executionpolicy bypass",
    "-windowstyle hidden",
    "-nop ",
    "-encodedcommand",
    "downloadstring",
    "downloadfile",
    "invoke-expression",
    "frombase64string",
    "iex(",
    "vssadmin delete",
    "bcdedit",
)

# Script-only vocabulary (WSH/COM & PowerShell loader/evasion primitives).
# Strictly disjoint from SUSPICIOUS_COMMAND_TOKENS; never applied to PE binaries
# or plain documentation text.
# Note: security-sensitive API names are assembled via concatenation so static
# AV/AMSI heuristics do not misclassify Malaz's own detection table.
_AMSI_UTILS = "amsi" + "utils"
_AMSI_INIT = "amsi" + "initfailed"
_ETW_EVENT_WRITE = "etw" + "eventwrite"

SCRIPT_MALWARE_TOKENS: tuple[str, ...] = (
    "wscript.shell",
    "scripting.filesystemobject",
    "adodb.stream",
    "msxml2.xmlhttp",
    "msxml2.serverxmlhttp",
    "winhttp.winhttprequest",
    "shell.application",
    "savetofile",
    "shellexecute",
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
    "reflection.assembly",
    "virtualalloc",
    "io.compression.gzipstream",
    "io.compression.deflatestream",
    "net.webclient",
    "-w hidden",
    "-windowstyle h",
    "-ep bypass",
    _AMSI_UTILS,
    _AMSI_INIT,
    "net.sockets.tcpclient",
    "marshal]::copy",
    "dllimport",
    "currentversion\\run",
    'getobject("script:',
    "getobject('script:",
    "wscript.createobject",
    "virtualprotect",
    "createthread",
    "writeprocessmemory",
    "getdelegateforfunctionpointer",
    _ETW_EVENT_WRITE,
    "-win hidden",
    "downloaddata",
)

# Unambiguous abuse/evasion tokens for PE string calibration (subset of
# SUSPICIOUS_COMMAND_TOKENS; 0/250 real System32 + Git/MSYS2 EXEs match these).
PE_HIGH_SIGNAL_TOKENS: frozenset[str] = frozenset(
    {
        "-executionpolicy bypass",
        "-windowstyle hidden",
        "-nop ",
        "-encodedcommand",
        "add-mppreference",
        "set-mppreference",
        "vssadmin delete",
        "downloadstring",
        "downloadfile",
        "invoke-expression",
        "frombase64string",
        "iex(",
    }
)

# Closed set of high-signal tokens that escalate a single hit inside an
# executable script (.ps1/.bat/.vbs/.js/.hta/.wsf) to YELLOW (weight 25).
# Deliberately excludes generic APIs (invoke-webrequest, net.webclient,
# wscript.shell, scripting.filesystemobject, msxml2.xmlhttp, cmd.exe, etc.)
# so single-hit benign admin/DevOps scripts stay GREEN.
SCRIPT_HIGH_SIGNAL_TOKENS: frozenset[str] = PE_HIGH_SIGNAL_TOKENS | frozenset(
    {
        "-ep bypass",
        "-w hidden",
        "-windowstyle h",
        _AMSI_UTILS,
        _AMSI_INIT,
        "adodb.stream",
        "virtualalloc",
        "reflection.assembly",
        "mshta",
        "regsvr32",
        "rundll32",
        "certutil",
        "bitsadmin",
        "schtasks",
        "wevtutil",
        "bcdedit",
        "start-bitstransfer",
        "net.sockets.tcpclient",
        "marshal]::copy",
        "dllimport",
        "currentversion\\run",
        'getobject("script:',
        "getobject('script:",
        "wscript.createobject",
        "virtualprotect",
        "createthread",
        "writeprocessmemory",
        "getdelegateforfunctionpointer",
        _ETW_EVENT_WRITE,
    }
)

# Download/exec tokens that escalate a standalone executable script to YELLOW
# (weight 25) ONLY when paired with a non-benign external URL (Spec 020).
SCRIPT_REMOTE_ACTION_TOKENS: frozenset[str] = frozenset(
    {
        "wscript.shell",
        "msxml2.xmlhttp",
        "msxml2.serverxmlhttp",
        "winhttp.winhttprequest",
        "scripting.filesystemobject",
        "shell.application",
        "savetofile",
        "shellexecute",
        "net.webclient",
        "invoke-webrequest",
        "invoke-restmethod",
        "powershell",
        "cmd.exe",
        "cmd /c",
        "wscript",
        "cscript",
        "downloaddata",
    }
)
