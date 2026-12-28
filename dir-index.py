#!/usr/bin/env python3
#
# Re-implementation of dir-index.cgi in Python
# (for use with nginx as an upstream SSR handler)
#
# SEE ALSO
# 1. Dockerfile
# 2. openwrt.conf
# 3. compose.yml
#
# Inspired by the firmware page rendering at https://downloads.openwrt.org/releases/25.12.6/targets/bcm53xx/generic/
#

import base64
import datetime
import hashlib
import html
import json
import os
import re
import subprocess
import tempfile
import urllib.request
from urllib.parse import quote, unquote
from pathlib import Path

# This should match what is provided in compose.yml under volumes
WEB_ROOT = "/srv/www/openwrt/www"
# The full URL path to the private loopback address that serves the JSON 
# autoindex endpoint
NGINX_INTERNAL_URL = "http://127.0.0.1:8080"
# The public key that was generated with openssl on the host of the 
# openwrt-builder docker container; see https://github.com/i8degrees/openwrt-builder.git
PUBLIC_KEY_PATH = "/srv/www/openwrt/www/public-key.pem"
# The absolute path to the associated CSS for decorating the HTML output of
# this script.
CSS_ABS_PATH = "/srv/www/openwrt/www/assets/css/dir-index.css"
CSS_MAIN_PATH = "/srv/www/nomlib/www/assets/css/main.css"
CSS_INLINE_FILE = "/assets/css/dir-index.css"
CSS_INLINE_MAIN = "https://nomlib.479831.xyz/assets/css/main.css"
PAGE_CACHE: dict[tuple[str, float], bytes] = {}
MAX_CACHE_ENTRIES = 256

# The default is to use this inline style sheet -- this only is used when
# a file in the CSS_ABS_PATH var is not found.
CSS = """
body { font-family: sans-serif; color: #333; max-width: 1250px; margin: 20px auto; padding: 0 15px; }
h1 { font-size: 1.5em; border-bottom: 1px solid #ccc; padding-bottom: 8px; }
h1 a { text-decoration: none; color: #0066cc; }
h2 { font-size: 1.2em; margin-top: 24px; }
table { width: 100%; border-collapse: collapse; margin-bottom: 25px; font-size: 0.9em; }
th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid #eee; vertical-align: top; }
th { background: #f8f8f8; font-weight: bold; }
tr:hover { background: #f4f8ff; }
a { color: #0066cc; text-decoration: none; }
a:hover { text-decoration: underline; }
.mono { font-family: monospace; font-size: 0.9em; color: #555; word-break: break-all; }
.device { font-weight: 600; color: #222; }
.badge { display: inline-block; background: #eef3f8; color: #335; font-size: 0.8em; padding: 1px 6px; border-radius: 3px; }
.sig-box { padding: 8px 12px; border-radius: 4px; margin-bottom: 18px; font-size: 0.9em; border: 1px solid #ddd; }
.sig-valid { background: #eef9f0; border-color: #b7e1c1; color: #1b5e20; }
.sig-invalid { background: #fdf0f0; border-color: #f5c2c2; color: #b71c1c; }
.sig-unknown { background: #fff9e6; border-color: #ffe082; color: #795548; }
.note { font-style: italic; color: #555; margin-bottom: 12px; }
"""

#CSS = ""
#try:
#    CSS = Path(f"{CSS_ABS_PATH}").read_text(encoding="utf-8")
#except FileNotFoundError:
#    print(f"Failed to locate file at {CSS_ABS_PATH}")
#except PermissionError:
#    print(f"File access was denied: {CSS_ABS_PATH}")
#except IsADirectoryError:
#    print(f"Failed to locate file at {CSS_ABS_PATH} -- this is a directory")
#except UnicodeDecodeError as e:
#    print(f"Failed to read file; encoding error in {CSS_ABS_PATH}: {e}")
#except OSError as e:
    # Catches remaining OS-level errors (e.g., NotADirectoryError, 
    # I/O errors, broken symlinks)
#    print(f"Filesystem error reading {CSS_ABS_PATH}: {e}")

IMG_RE = re.compile(r"^(openwrt-[\d.]+-[^-]+-[^-]+-)(.+)$")

def get_dir_fingerprint(target_dir: str) -> float:
    """Compute a fast modification fingerprint from directory + metadata files."""
    mtimes = [os.stat(target_dir).st_mtime]
    for meta in ("sha256sums", "sha256sums.sig", "sha256sums.asc", "profiles.json"):
        p = os.path.join(target_dir, meta)
        if os.path.exists(p):
            mtimes.append(os.stat(p).st_mtime)
    if os.path.exists(PUBLIC_KEY_PATH):
        mtimes.append(os.stat(PUBLIC_KEY_PATH).st_mtime)
    return max(mtimes)

def get_pubkey_fingerprint() -> str:
    """Returns a short SHA-256 fingerprint of the DER-encoded public key."""
    try:
        res = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", PUBLIC_KEY_PATH, "-outform", "DER"],
            capture_output=True,
            timeout=2,
        )
        if res.returncode == 0 and res.stdout:
            return hashlib.sha256(res.stdout).hexdigest()[:16].upper()
    except Exception:
        pass
    return ""

def verify_openssl_signature(target_dir: str) -> tuple[str, str] | None:
    """
    Verifies sha256sums against sha256sums.sig (or sha256sums.asc) using OpenSSL.
    Supports both raw binary signatures and Base64-encoded signatures.
    """
    sums_file = os.path.join(target_dir, "sha256sums")
    if not os.path.isfile(sums_file):
        return None

    sig_file = None
    for candidate in ("sha256sums.sig", "sha256sums.asc"):
        p = os.path.join(target_dir, candidate)
        if os.path.isfile(p):
            sig_file = p
            break

    if not sig_file:
        return None

    sig_name = os.path.basename(sig_file)
    if not os.path.isfile(PUBLIC_KEY_PATH):
        return ("sig-unknown", f"Signature present (<code>{sig_name}</code>), but public key not found.")

    try:
        with open(sig_file, "rb") as f:
            raw_sig = f.read()

        # Detect if the signature is Base64-encoded ASCII rather than raw binary
        stripped = raw_sig.strip()
        is_base64 = False
        if stripped and all(32 <= b <= 126 or b in (10, 13) for b in stripped):
            try:
                decoded = base64.b64decode(stripped, validate=True)
                if decoded:
                    raw_sig = decoded
                    is_base64 = True
            except Exception:
                pass

        with tempfile.NamedTemporaryFile(delete=True) as tmp_sig:
            tmp_sig.write(raw_sig)
            tmp_sig.flush()

            res = subprocess.run(
                [
                    "openssl", "dgst", "-sha256",
                    "-verify", PUBLIC_KEY_PATH,
                    "-signature", tmp_sig.name,
                    sums_file,
                ],
                capture_output=True,
                text=True,
                timeout=3,
            )

        if res.returncode == 0:
            fp = get_pubkey_fingerprint()
            fp_note = f" (Key SHA-256: <code>{fp}</code>)" if fp else ""
            fmt_note = " [base64]" if is_base64 else ""
            return (
                "sig-valid",
                f"Valid OpenSSL signature verified for <code>sha256sums</code> via <code>{sig_name}</code>{fmt_note}{fp_note}.",
            )
        return ("sig-invalid", f"WARNING: OpenSSL signature verification failed for <code>{sig_name}</code>!")
    except Exception as exc:
        return ("sig-unknown", f"Signature verification error: {html.escape(str(exc))}")

def parse_sha256sums(target_dir: str) -> dict[str, str]:
    sums_file = os.path.join(target_dir, "sha256sums")
    checksums = {}
    if os.path.isfile(sums_file):
        with open(sums_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2:
                    checksums[parts[-1].lstrip("*")] = parts[0]
    return checksums

def parse_profiles(target_dir: str) -> dict[str, tuple[str, str]]:
    platform_dir = f"{target_dir}"
    profiles_file = f"{platform_dir}/profiles.json" #, f"{platform_dir}/profiles.json")
    print(f"DEBUG: {profiles_file}")
    file_meta = {}
    if not os.path.isfile(profiles_file):
        print(f"DEBUG: Failed to find {profiles_file}.")
        return file_meta

    try:
        with open(profiles_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            #print(f"DEBUG: data={data}")
    except (OSError, json.JSONDecodeError):
        return file_meta

    for profile in data.get("profiles", {}).values():
        titles = []
        for t in profile.get("titles", []):
            if "title" in t:
                titles.append(t["title"])
            else:
                label = f"{t.get('vendor', '')} {t.get('model', '')} {t.get('variant', '')}".strip()
                target_model = f"{t.get('target', '')} {t.get('version_number', '')} {t.get('variant', '')}".strip()
                if label:
                    titles.append(label)
        
        device_label = " / ".join(titles)
        #device_target = " / ".join(target_model)
        print(f"DEBUG: device_label={device_label}")
        for img in profile.get("images", []):
            fname = img.get("name")
            img_type = img.get("type", "")
            if fname:
                file_meta[fname] = (device_label, img_type)

    return file_meta

def format_size(size_bytes: int | None) -> str:
    if size_bytes is None:
        return "-"
    return f"{size_bytes / 1024:.1f} KB"

def format_date(mtime_str: str) -> str:
    try:
        dt = datetime.datetime.strptime(mtime_str, "%a, %d %b %Y %H:%M:%S %Z")
        return dt.strftime("%a %b %d %H:%M:%S %Y")
    except ValueError:
        return html.escape(mtime_str)

def build_breadcrumbs(req_path: str) -> str:
    parts = [p for p in req_path.split("/") if p]
    acc = "/"
    crumbs = ['<a href="/"><em>(root)</em></a>']
    for part in parts:
        acc += quote(part) + "/"
        crumbs.append(f'<a href="{acc}">{html.escape(part)}</a>')
    return " / ".join(crumbs) + " /"

def render_page(
    req_path: str,
    entries: list[dict],
    checksums: dict[str, str],
    profiles: dict[str, tuple[str, str]],
    sig_status: tuple[str, str] | None,
) -> bytes:
  images = []
  supp = []
  prefix = ""

  for item in entries:
    name = item.get("name", "")
    itype = item.get("type", "")
    m = IMG_RE.match(name) if itype == "file" else None
    if m and not name.endswith((".manifest", ".json")):
      prefix = m.group(1)
      images.append((item, m.group(2)))
    else:
      supp.append(item)

  has_profiles = bool(profiles)
  images.sort(
      key=lambda x: (profiles.get(x[0]["name"], ("~", ""))[0].lower(), x[1])
  )
  supp.sort(
      key=lambda x: (0 if x.get("type") == "directory" else 1, x.get("name", ""))
  )

  out = [
      "<!DOCTYPE html>",
      '<html lang="en">',
      "<head>",
      '<meta charset="utf-8">',
      f"<title>Index of {html.escape(req_path)}</title>",
  ]

  # If we find a style sheet placed in the `assets/css` directory with
  # the filename of dir-index.css, then we will assume that the user
  # wishes to overwrite the inline CSS default that is included in this 
  # file
  if os.path.exists(CSS_ABS_PATH):
      out.append(f'<link rel="stylesheet" href="{html.escape(CSS_INLINE_FILE)}" />')
  if os.path.exists(CSS_MAIN_PATH):
      out.append(f'<link rel="stylesheet" href="{html.escape(CSS_INLINE_MAIN)}" />')
  else:
      # inline CSS that is present as a string in this file
      out.append(f"<style>{CSS}</style>")

  out.append(
      "</head>"
      "<body>"
      f"<h1>Index of {build_breadcrumbs(req_path)}</h1>"
  )

  if sig_status:
    css_cls, msg = sig_status
    out.append(f'<div class="sig-box {css_cls}">{msg}</div>')

  # !! Use this label for arch image
  target_label = "bcm53xx/generic"

  if images:
    out.append("<h2>Image Files</h2>")
    out.append(f"<p>These are the image files for the {target_label} target. Check that the sha256sum of the file you downloaded matches the sha256sum below.")
    out.append("fShortened image file names below have the same prefix: openwrt-25.12.6-bcm53xx-generic-...</p>")
    out.append(
        '<p class="note">Shortened image file names below have the same prefix:'
        f" <strong>{html.escape(prefix)}...</strong></p>"
    )
    device_col = "<th>Device</th><th>Type</th>" if has_profiles else ""
    out.append(
        f"<table><thead><tr>{device_col}"
        "<th>Image for your Device</th><th>sha256sum</th><th>File"
        " Size</th><th>Date</th></tr></thead><tbody>"
    )
    for item, short_name in images:
      fname = item["name"]
      sha = html.escape(checksums.get(fname, "-"))
      size = format_size(item.get("size"))
      mtime = format_date(item.get("mtime", ""))
      if has_profiles:
        dev_name, img_type = profiles.get(fname, ("-", "-"))
        badge = (
            f'<span class="badge">{html.escape(img_type)}</span>'
            if img_type and img_type != "-"
            else "-"
        )
        dev_cells = (
            f'<td class="n device">{html.escape(dev_name)}</td><td>{badge}</td>'
        )
      else:
        dev_cells = ""

      out.append(
          f"<tr>{dev_cells}"
          f'<td><a href="{quote(fname)}">{html.escape(short_name)}</a></td>'
          f'<td class="mono">{sha}</td><td>{size}</td><td>{mtime}</td></tr>'
      )
    out.append("</tbody></table>")

  out.append("<h2>Supplementary Files</h2>")
  out.append("<p>These are supplementary resources for the bcm53xx/generic target. They include build tools, the imagebuilder, sha256sum, GPG signature file, and other useful files.</p>")
  out.append(
      "<table><thead><tr>"
      "<th>Filename</th><th>sha256sum</th><th>File Size</th><th>Date</th>"
      "</tr></thead><tbody>"
  )

  if req_path != "/":
    out.append('<tr><td><a href="../">../</a></td><td>-</td><td>-</td><td>-</td></tr>')

  for item in supp:
    fname = item["name"]
    is_dir = item.get("type") == "directory"
    display = f"{fname}/" if is_dir else fname
    href = f"{quote(fname)}/" if is_dir else quote(fname)
    sha = "-" if is_dir else html.escape(checksums.get(fname, "-"))
    size = "-" if is_dir else format_size(item.get("size"))
    mtime = format_date(item.get("mtime", ""))
    out.append(
        f'<tr><td><a href="{href}">{html.escape(display)}</a></td>'
        f'<td class="mono">{sha}</td><td>{size}</td><td>{mtime}</td></tr>'
    )

  out.append(f"</tbody></table>")
  out.append(f"<footer>Made with <span class='icon-heart pink'>love</span> by Jeffrey Carpenter</footer>")
  out.append(f"</body></html>")
  return "\n".join(out).encode("utf-8")


def application(environ, start_response):
  raw_path = environ.get("PATH_INFO", "/")
  req_path = unquote(raw_path)
  if not req_path.endswith("/"):
    req_path += "/"

  rel_path = req_path.lstrip("/")
  target_dir = os.path.realpath(os.path.join(WEB_ROOT, rel_path))
  print(f"DEBUG: target_dir={target_dir}")
  if not target_dir.startswith(os.path.realpath(WEB_ROOT)) or not os.path.isdir(
      target_dir
  ):
    start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8")])
    return [b"404 Not Found"]

  cache_key = (target_dir, get_dir_fingerprint(target_dir))
  body = PAGE_CACHE.get(cache_key)

  if body is None:
    encoded_path = "/".join(quote(p) for p in req_path.split("/"))
    try:
      with urllib.request.urlopen(
          f"{NGINX_INTERNAL_URL}{encoded_path}", timeout=2
      ) as resp:
        entries = json.loads(resp.read().decode("utf-8"))
    except Exception:
      start_response(
          "502 Bad Gateway", [("Content-Type", "text/plain; charset=utf-8")]
      )
      return [b"502 Bad Gateway: Failed to read Nginx autoindex"]

    checksums = parse_sha256sums(target_dir)
    profiles = parse_profiles(target_dir)
    print(f"DEBUG: profiles exists from dir={target_dir}")
    sig_status = verify_openssl_signature(target_dir)
    print(f"DEBUG: signatures={sig_status} from dir={target_dir}")
    body = render_page(req_path, entries, checksums, profiles, sig_status)

    if len(PAGE_CACHE) >= MAX_CACHE_ENTRIES:
      PAGE_CACHE.clear()
    PAGE_CACHE[cache_key] = body

  start_response(
      "200 OK",
      [
          ("Content-Type", "text/html; charset=utf-8"),
          ("Content-Length", str(len(body))),
      ],
  )
  return [body]

