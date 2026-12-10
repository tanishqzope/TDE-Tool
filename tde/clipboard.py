"""Cross-platform zero-dependency clipboard integration."""

from __future__ import annotations

import ctypes
import shutil
import subprocess
import sys
import time
from typing import Optional

from tde.ui import TdeError


_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002


def _win32_copy(text: str) -> bool:
    """Copy text to Windows clipboard using Win32 ctypes."""
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.EmptyClipboard.argtypes = []
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.02)
    if not opened:
        return False

    h_mem = None
    try:
        user32.EmptyClipboard()
        encoded = text.encode("utf-16-le") + b"\x00\x00"
        h_mem = kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(encoded))
        if not h_mem:
            return False
        ptr = kernel32.GlobalLock(h_mem)
        if not ptr:
            kernel32.GlobalFree(h_mem)
            return False
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            kernel32.GlobalUnlock(h_mem)
        if not user32.SetClipboardData(_CF_UNICODETEXT, h_mem):
            kernel32.GlobalFree(h_mem)
            return False
        # Ownership transfers to the system on success
        h_mem = None
        return True
    finally:
        user32.CloseClipboard()


def _win32_paste() -> Optional[str]:
    """Read Unicode text from Windows clipboard using Win32 ctypes."""
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    user32.IsClipboardFormatAvailable.argtypes = [ctypes.c_uint]
    user32.IsClipboardFormatAvailable.restype = ctypes.c_int
    if not user32.IsClipboardFormatAvailable(_CF_UNICODETEXT):
        return None

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.GetClipboardData.argtypes = [ctypes.c_uint]
    user32.GetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.02)
    if not opened:
        return None

    try:
        handle = user32.GetClipboardData(_CF_UNICODETEXT)
        if not handle:
            return None
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    finally:
        user32.CloseClipboard()


def _run_clip_cmd(cmd: list, *, input_text: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
    )


def _tk_copy(text: str) -> bool:
    try:
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update()
        root.destroy()
        return True
    except Exception:
        return False


def _tk_paste() -> Optional[str]:
    try:
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        try:
            return root.clipboard_get()
        finally:
            root.destroy()
    except Exception:
        return None


def copy_text(text: str) -> None:
    """Copy *text* to the system clipboard using stdlib/OS utilities."""
    if sys.platform.startswith("win"):
        try:
            if _win32_copy(text):
                return
        except Exception:
            pass
        if shutil.which("clip"):
            res = subprocess.run(["clip"], input=text.encode("utf-16-le"), capture_output=True, timeout=5)
            if res.returncode == 0:
                return
        if _tk_copy(text):
            return
        raise TdeError("Failed to write to the Windows clipboard.")

    if sys.platform == "darwin":
        if shutil.which("pbcopy"):
            res = _run_clip_cmd(["pbcopy"], input_text=text)
            if res.returncode == 0:
                return
        if _tk_copy(text):
            return
        raise TdeError("Failed to write to macOS clipboard (pbcopy unavailable).")

    # Linux / BSD (Wayland first, then X11)
    candidates = [
        (["wl-copy"], "wl-copy"),
        (["xclip", "-selection", "clipboard"], "xclip"),
        (["xsel", "--clipboard", "--input"], "xsel"),
    ]
    for cmd, exe in candidates:
        if shutil.which(exe):
            res = _run_clip_cmd(cmd, input_text=text)
            if res.returncode == 0:
                return

    if _tk_copy(text):
        return

    raise TdeError(
        "No clipboard utility available. Install 'wl-clipboard', 'xclip', or 'xsel' on Linux."
    )


def paste_text() -> str:
    """Read text from the system clipboard using stdlib/OS utilities."""
    if sys.platform.startswith("win"):
        try:
            val = _win32_paste()
            if val is not None:
                return val
        except Exception:
            pass
        if shutil.which("powershell"):
            res = _run_clip_cmd(["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"])
            if res.returncode == 0 and res.stdout is not None:
                return res.stdout.rstrip("\r\n") if res.stdout.endswith("\r\n") else res.stdout
        tk_val = _tk_paste()
        if tk_val is not None:
            return tk_val
        raise TdeError("Clipboard is empty or does not contain readable text.")

    if sys.platform == "darwin":
        if shutil.which("pbpaste"):
            res = _run_clip_cmd(["pbpaste"])
            if res.returncode == 0:
                return res.stdout
        tk_val = _tk_paste()
        if tk_val is not None:
            return tk_val
        raise TdeError("Failed to read from macOS clipboard (pbpaste unavailable).")

    candidates = [
        (["wl-paste", "--no-newline"], "wl-paste"),
        (["xclip", "-selection", "clipboard", "-o"], "xclip"),
        (["xsel", "--clipboard", "--output"], "xsel"),
    ]
    for cmd, exe in candidates:
        if shutil.which(exe):
            res = _run_clip_cmd(cmd)
            if res.returncode == 0:
                return res.stdout

    tk_val = _tk_paste()
    if tk_val is not None:
        return tk_val

    raise TdeError(
        "No clipboard utility available. Install 'wl-clipboard', 'xclip', or 'xsel' on Linux."
    )
