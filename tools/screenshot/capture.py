#!/usr/bin/env python3
"""Hostile-page Chromium screenshot wrapper for OrionWeave."""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

from playwright.sync_api import sync_playwright

MASK_JS = r"""
() => {
  const SECRET_RE = /(bearer\s+[A-Za-z0-9._-]{12,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|(?:api[_-]?key|secret|token|password|cookie|authorization)\s*[:=]\s*\S+)/i;

  function maskEl(el) {
    el.style.setProperty("background-color", "#111827", "important");
    el.style.setProperty("color", "#111827", "important");
    el.style.setProperty("border-color", "#111827", "important");
    el.style.setProperty("text-shadow", "none", "important");
    if (el.tagName === "INPUT" || el.tagName === "TEXTAREA") {
      el.value = "";
    }
  }

  function walk(root) {
    if (!root) return;
    const all = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of all) {
      if (el.tagName === "INPUT") {
        const t = (el.getAttribute("type") || "").toLowerCase();
        const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
        if (t === "password" || ac.startsWith("cc-") || ac === "one-time-code") {
          maskEl(el);
        }
      }
      if (el.hasAttribute && (el.hasAttribute("data-orion-redact") || el.hasAttribute("data-sensitive"))) {
        maskEl(el);
      }
      if (el.childNodes) {
        for (const child of el.childNodes) {
          if (child.nodeType === 3 && child.nodeValue && SECRET_RE.test(child.nodeValue)) {
            maskEl(el);
            break;
          }
        }
      }
      if (el.shadowRoot) {
        walk(el.shadowRoot);
      }
      if (el.tagName === "IFRAME") {
        try {
          if (el.contentDocument) {
            walk(el.contentDocument);
          }
        } catch (_) {
          // Cross-origin iframe cannot be accessed from DOM.
        }
      }
    }
  }

  walk(document);
}
"""


def _setup_nss_db() -> None:
    ca_path = Path(os.environ.get("SSL_CERT_FILE", "/etc/orionweave/ca.pem"))
    if not ca_path.is_file():
        return
    nss_dir = Path("/tmp/.pki/nssdb")
    shutil.rmtree(nss_dir, ignore_errors=True)
    nss_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["certutil", "-d", f"sql:{nss_dir}", "-N", "--empty-password"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "certutil",
            "-d",
            f"sql:{nss_dir}",
            "-A",
            "-t",
            "C,,",
            "-n",
            "orionweave-proxy-ca",
            "-i",
            str(ca_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _is_uniform_png(data: bytes) -> bool:
    """Detect completely blank/solid single-color PNGs via minimal IDAT scan."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    pos = 8
    idat = bytearray()
    width = 0
    color_type = 0
    bit_depth = 0
    while pos + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos : pos + 8])
        chunk = data[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(chunk) >= 10:
            width, _height, bit_depth, color_type = struct.unpack(">IIBB", chunk[:10])
        elif ctype == b"IDAT":
            idat.extend(chunk)
        elif ctype == b"IEND":
            break
    if not idat or width == 0 or bit_depth != 8:
        return False
    bpp = {2: 3, 6: 4, 0: 1, 4: 2}.get(color_type, 0)
    if bpp == 0:
        return False
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error:
        return False
    stride = 1 + width * bpp
    if len(raw) < stride:
        return False
    # Check first few scanlines supporting PNG filters 0 (None), 1 (Sub), and 2 (Up).
    first_pixel = raw[1 : 1 + bpp]
    sample_rows = min(len(raw) // stride, 64)
    for r in range(sample_rows):
        row = raw[r * stride : (r + 1) * stride]
        ftype = row[0]
        if ftype == 0:
            if row[1:] != first_pixel * width:
                return False
        elif ftype == 1:
            if row[1 : 1 + bpp] != first_pixel or row[1 + bpp :] != b"\x00" * ((width - 1) * bpp):
                return False
        elif ftype == 2 and r > 0:
            if row[1:] != b"\x00" * (width * bpp):
                return False
        else:
            return False
    return True


def capture_url(url: str, capture_raw: bool, timeout_ms: int, max_bytes: int) -> dict[str, Any]:
    _setup_nss_db()
    args = [
        "--incognito",
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-features=WebRtcHideLocalIpsWithMdns,DownloadBubble",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-dev-shm-usage",
        "--no-first-run",
    ]
    result: dict[str, Any] = {
        "url": url,
        "status": "failed",
        "reason": "",
        "http_status": 0,
    }
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=args)
        try:
            context = browser.new_context(
                viewport={"width": 1280, "height": 800},
                accept_downloads=False,
                service_workers="block",
                ignore_https_errors=False,
            )
            page = context.new_page()
            page.on("dialog", lambda d: d.dismiss())
            page.on("download", lambda d: d.cancel())

            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            if resp is None:
                result["reason"] = "no_response"
                return result
            result["http_status"] = resp.status
            if resp.status >= 400:
                result["reason"] = f"http_{resp.status}"
                return result

            page.wait_for_timeout(500)

            cdp = context.new_cdp_session(page)
            raw_bytes: bytes | None = None
            if capture_raw:
                raw_b64 = cdp.send("Page.captureScreenshot", {"format": "png"})["data"]
                raw_bytes = base64.b64decode(raw_b64)
                if len(raw_bytes) > max_bytes:
                    result["reason"] = f"raw_png_exceeds_max_bytes:{len(raw_bytes)}"
                    return result

            # Freeze page scripts via CDP before masking so page JS cannot revert masks.
            cdp.send("Emulation.setScriptExecutionDisabled", {"value": True})
            page.evaluate(MASK_JS)
            red_b64 = cdp.send("Page.captureScreenshot", {"format": "png"})["data"]
            redacted_bytes = base64.b64decode(red_b64)
            if len(redacted_bytes) > max_bytes:
                result["reason"] = f"redacted_png_exceeds_max_bytes:{len(redacted_bytes)}"
                return result

            if _is_uniform_png(redacted_bytes):
                result["status"] = "blank"
                result["reason"] = "uniform_blank_image"
                return result

            result["status"] = "captured"
            result["redacted_png_b64"] = base64.b64encode(redacted_bytes).decode("ascii")
            if raw_bytes is not None:
                result["raw_png_b64"] = base64.b64encode(raw_bytes).decode("ascii")
            return result
        except Exception as exc:  # noqa: BLE001
            result["reason"] = str(exc)[:300]
            return result
        finally:
            browser.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", action="version", version="orionweave-screenshot 1.0.0")
    parser.add_argument("target_url", nargs="?")
    parser.add_argument("--url")
    parser.add_argument("--raw", action="store_true")
    parser.add_argument("--timeout-ms", type=int, default=15000)
    parser.add_argument("--max-bytes", type=int, default=5 * 1024 * 1024)
    args = parser.parse_args()

    url = args.url or args.target_url
    if not url and not sys.stdin.isatty():
        stdin_lines = [line.strip() for line in sys.stdin.read().splitlines() if line.strip()]
        if stdin_lines:
            url = stdin_lines[0]
    if not url:
        parser.error("target URL is required")

    capture_raw = args.raw or os.environ.get("ORIONWEAVE_CAPTURE_RAW") == "1"
    timeout_ms = int(os.environ.get("ORIONWEAVE_CAPTURE_TIMEOUT_MS", str(args.timeout_ms)))
    max_bytes = int(os.environ.get("ORIONWEAVE_CAPTURE_MAX_BYTES", str(args.max_bytes)))

    out = capture_url(url, capture_raw, timeout_ms, max_bytes)
    sys.stdout.write(json.dumps(out) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
