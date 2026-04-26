#!/usr/bin/env python3
"""
claude_safe_copy.py — Copy the last Claude Code assistant message to the clipboard
WITHOUT leaking the content into host EDR / SIEM telemetry pipelines.

Context: Claude Code's built-in clipboard write (used by `/copy`, by terminal text
selection when `copy on select` is enabled, and by Ctrl+C copy after selection)
spawns a subprocess that passes the user's content as a literal in the process
command-line arguments. Concretely:

  - Windows (documented in issue #53395):
      `powershell.exe -NoProfile -Command "Set-Clipboard -Value
       ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<BASE64>')))"`
  - macOS / Linux: similar argv-passed clipboard write pattern is reported in
    near-miss issue #41954; cross-platform audit recommended.

EDR products (Microsoft Defender for Endpoint, CrowdStrike Falcon, SentinelOne,
Sysmon EID 1, macOS EDR, Linux auditd, etc.) capture the full process command line
into telemetry tables (e.g., `DeviceProcessEvents.ProcessCommandLine`), where the
content is trivially decodable and retained for 30+ days. See:
  https://github.com/anthropics/claude-code/issues/53395

This script avoids the leak by:
  1. Reading the latest auto-stored session `.jsonl` directly from disk.
     Claude Code persists every session under `~/.claude/projects/<encoded-cwd>/`
     regardless of clipboard usage — zero subprocess / clipboard interaction needed
     to access the content.
  2. Extracting the text content of the last assistant message.
  3. Piping that content to the OS-native clipboard tool via STDIN. All four
     platforms supported below accept content via stdin; the content NEVER appears
     in any process argv, so EDR `ProcessCommandLine` capture sees only the literal
     name of the clipboard binary.

Platform support (auto-detected):
  - Linux Wayland -> wl-copy (stdin, UTF-8)
  - Linux X11     -> xclip -selection clipboard -i (stdin, UTF-8)
  - macOS         -> pbcopy (stdin, UTF-8)
  - Windows       -> clip.exe (stdin, UTF-16-LE BOM)

Usage:
    python claude_safe_copy.py            # copy last assistant message of current project
    python claude_safe_copy.py --print    # print to stdout instead of clipboard (test mode)
    python claude_safe_copy.py --project <path>   # specify project dir explicitly
    python claude_safe_copy.py --session <uuid>   # specific session file (without .jsonl)

Verified on Windows with an EDR that captures `ProcessCommandLine` (running this
script produces 0 events on a query like:
    DeviceProcessEvents | where ProcessCommandLine has "Set-Clipboard"
        and ProcessCommandLine has "FromBase64String"
).
Verification on macOS / Linux EDRs welcomed from the community.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def encode_cwd_for_claude(cwd: Path) -> str:
    """Claude Code encodes the project dir by replacing `:`, `\\`, `/` with `-`.

    Example (Windows): ``C:\\path\\to\\project`` -> ``C--path-to-project``
    Same rule applies on macOS / Linux (path separators replaced with ``-``).
    """
    return str(cwd.resolve()).replace(":", "-").replace("\\", "-").replace("/", "-")


def find_current_project_dir() -> Path:
    base = Path.home() / ".claude" / "projects"
    encoded = encode_cwd_for_claude(Path.cwd())
    candidate = base / encoded
    if not candidate.is_dir():
        raise FileNotFoundError(
            f"No Claude Code project dir for cwd {Path.cwd()}\n"
            f"  Expected: {candidate}\n"
            f"  Hint: run this from the project root, or pass --project explicitly."
        )
    return candidate


def find_latest_jsonl(project_dir: Path) -> Path:
    files = list(project_dir.glob("*.jsonl"))
    if not files:
        raise FileNotFoundError(f"No *.jsonl session in {project_dir}")
    return max(files, key=lambda p: p.stat().st_mtime)


def extract_last_assistant_text(jsonl_path: Path) -> str:
    """Walk the JSONL and return the text of the last assistant message.

    Claude Code session format: one JSON object per line. Assistant messages have
    `type == "assistant"` (or `role == "assistant"` in some variants) and a `message`
    object whose `content` is either a string or a list of content blocks
    `[{"type": "text", "text": "..."}, {"type": "tool_use", ...}, ...]`.
    Only `text` blocks are extracted.
    """
    last_text: str | None = None
    with jsonl_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue

            is_assistant = (
                msg.get("type") == "assistant"
                or msg.get("role") == "assistant"
                or msg.get("message", {}).get("role") == "assistant"
            )
            if not is_assistant:
                continue

            content = (
                msg.get("message", {}).get("content")
                if isinstance(msg.get("message"), dict)
                else msg.get("content")
            )

            if isinstance(content, str):
                if content.strip():
                    last_text = content
            elif isinstance(content, list):
                parts = [
                    b.get("text", "")
                    for b in content
                    if isinstance(b, dict) and b.get("type") == "text" and b.get("text")
                ]
                if parts:
                    last_text = "\n".join(parts)

    if not last_text:
        raise ValueError(f"No assistant text message found in {jsonl_path}")
    return last_text


def _detect_clipboard_command() -> tuple[list[str], str]:
    """Return (argv, encoding) for the OS-native clipboard tool.

    All branches feed content via STDIN so the user's text never appears in any
    process argv (which is what EDR ProcessCommandLine telemetry captures).
    """
    plat = sys.platform

    if plat.startswith("linux"):
        # Prefer Wayland tool if WAYLAND_DISPLAY is set, else fall back to X11.
        if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
            return (["wl-copy"], "utf-8")
        if shutil.which("xclip"):
            return (["xclip", "-selection", "clipboard", "-i"], "utf-8")
        if shutil.which("xsel"):
            return (["xsel", "--clipboard", "--input"], "utf-8")
        raise RuntimeError(
            "Linux: no clipboard tool found. Install one of: wl-clipboard "
            "(Wayland), xclip or xsel (X11)."
        )

    if plat == "darwin":
        # pbcopy ships with macOS; reads stdin as UTF-8 by default.
        return (["pbcopy"], "utf-8")

    if plat.startswith("win"):
        # clip.exe is in System32 since Vista. Accepts UTF-16-LE with BOM.
        return (["clip.exe"], "utf-16-le-bom")

    raise RuntimeError(f"Unsupported platform: {plat}")


def safe_copy(content: str) -> tuple[str, int]:
    """Pipe content to the OS-native clipboard tool via stdin.

    Returns a (tool_name, char_count) tuple for status reporting.
    Critically: content is NEVER passed in argv — it goes through stdin.
    """
    argv, encoding = _detect_clipboard_command()

    if encoding == "utf-16-le-bom":
        payload = b"\xff\xfe" + content.encode("utf-16-le")
    else:
        payload = content.encode("utf-8")

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    proc.communicate(input=payload)
    if proc.returncode != 0:
        raise RuntimeError(f"{argv[0]} exited with code {proc.returncode}")
    return (argv[0], len(content))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safely copy the last Claude Code assistant message to clipboard.",
        epilog="See https://github.com/anthropics/claude-code/issues/53395",
    )
    parser.add_argument(
        "--project", type=Path, default=None,
        help="Claude Code project dir (default: auto-detect from cwd)",
    )
    parser.add_argument(
        "--session", type=str, default=None,
        help="Specific session UUID (default: latest by mtime)",
    )
    parser.add_argument(
        "--print", dest="print_only", action="store_true",
        help="Print to stdout instead of copying (testing only — stdout may be captured)",
    )
    args = parser.parse_args()

    try:
        project_dir = args.project or find_current_project_dir()
        if args.session:
            jsonl = project_dir / f"{args.session}.jsonl"
            if not jsonl.is_file():
                raise FileNotFoundError(f"Session not found: {jsonl}")
        else:
            jsonl = find_latest_jsonl(project_dir)

        text = extract_last_assistant_text(jsonl)

        if args.print_only:
            print(text)
        else:
            tool, n_chars = safe_copy(text)
            n_lines = text.count("\n") + 1
            print(
                f"OK Copied {n_chars} chars / {n_lines} lines from {jsonl.name}",
                file=sys.stderr,
            )
            print(
                f"    (via {tool} stdin pipe -- content never appears in any process argv)",
                file=sys.stderr,
            )
        return 0
    except (FileNotFoundError, ValueError, RuntimeError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
