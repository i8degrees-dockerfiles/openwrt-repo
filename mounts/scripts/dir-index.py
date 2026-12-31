#!/usr/bin/env python3
#
# Re-implementation of dir-index.cgi in Python
# (for use with nginx as an upstream SSR handler)
#
# SEE ALSO
# 1. Dockerfile
# 2. openwrt-repo.conf
# 3. compose.yml
#
# Inspired by the firmware page rendering at https://downloads.openwrt.org/releases/25.12.6/targets/bcm53xx/generic/

from collections import OrderedDict
import base64
import datetime
import hashlib
import html
import json
import logging
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from urllib.parse import quote, unquote

logger = logging.getLogger(__name__)
if os.environ.get("DIR_INDEX_DEBUG"):
    logging.basicConfig(level=logging.DEBUG)

# Configuration (override via environment variables where appropriate)
WEB_ROOT = os.environ.get("DIR_INDEX_WEB_ROOT", "/srv/www/openwrt/www")
# openwrt-repo-nginx-1 docker container service
NGINX_INTERNAL_URL = os.environ.get("DIR_INDEX_NGINX_URL", "http://nginx:8080")
PUBLIC_KEY_PATH = os.environ.get(
    "DIR_INDEX_PUBLIC_KEY", "/srv/www/openwrt/www/public-key.pem"
)
PROFILES_PATH = os.environ.get(
    "DIR_INDEX_PROFILES", "/srv/www/openwrt/www/snapshots/targets/bcm53xx/generic/profiles.json"
)
FW_CHECKSUMS_PATH = os.environ.get(
    "DIR_INDEX_FW_CHECKSUMS", "/srv/www/openwrt/www/snapshots/targets/bcm53xx/generic/sha256sums"
)
PKG_CHECKSUMS_PATH = os.environ.get(
    "DIR_INDEX_PKG_CHECKSUMS", "/srv/www/openwrt/www/snapshots/arm_cortex-a9/sha256sums"
)
CSS_ABS_PATH = "/srv/www/openwrt/www/assets/css/dir-index.css"
CSS_MAIN_PATH = "/srv/www/nomlib/www/assets/css/main.css"
CSS_INLINE_FILE = "/assets/css/dir-index.css"
CSS_INLINE_STYLE = "/assets/css/style.css"
CSS_INLINE_MAIN = "https://nomlib.479831.xyz/assets/css/main.css"

HTML_LOGO_ASSET_PATH = "/assets/images/openwrt-logo-white-and-light-blue.svg"

PAGE_CACHE: OrderedDict[tuple[str, float], bytes] = OrderedDict()
MAX_CACHE_ENTRIES = 256

DEFAULT_CSS = """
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

IMG_RE = re.compile(
    r"^(openwrt-(?:[\d.]+|snapshot-[^-]+-[^-]+)-[^-]+-[^-]+-)(.+)$"
)

def _safe_mtime(path: str) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0


def get_dir_fingerprint(target_dir: str) -> float:
    """Compute a fast modification fingerprint from directory, metadata, and CSS."""
    paths = [
        target_dir,
        PUBLIC_KEY_PATH,
        CSS_ABS_PATH,
        CSS_MAIN_PATH,
        *(os.path.join(target_dir, m) for m in ("sha256sums", "sha256sums.sig", "sha256sums.asc", "profiles.json")),
    ]
    return max(_safe_mtime(p) for p in paths)


def get_pubkey_fingerprint() -> str:
    """Return a short SHA-256 fingerprint of the DER-encoded public key."""
    try:
        res = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", PUBLIC_KEY_PATH, "-outform", "DER"],
            capture_output=True,
            timeout=2,
        )
        if res.returncode == 0 and res.stdout:
            return hashlib.sha256(res.stdout).hexdigest()[:16].upper()
    except OSError as exc:
        logger.debug("Failed to fingerprint public key: %s", exc)
    return ""


def verify_openssl_signature(target_dir: str) -> tuple[str, str] | None:
    """Verify sha256sums against sha256sums.sig or sha256sums.asc using OpenSSL."""
    sums_file = os.path.join(target_dir, "sha256sums")
    if not os.path.isfile(sums_file):
        return None

    sig_file = next(
        (
            os.path.join(target_dir, name)
            for name in ("sha256sums.sig", "sha256sums.asc")
            if os.path.isfile(os.path.join(target_dir, name))
        ),
        None,
    )
    if not sig_file:
        return None

    sig_name = html.escape(os.path.basename(sig_file))
    if not os.path.isfile(PUBLIC_KEY_PATH):
        return (
            "sig-unknown",
            f"Signature present (<code>{sig_name}</code>), but public key not found.",
        )

    try:
        with open(sig_file, "rb") as f:
            raw_sig = f.read()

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
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-verify",
                    PUBLIC_KEY_PATH,
                    "-signature",
                    tmp_sig.name,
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

        stderr = (res.stderr or "").strip()
        if res.returncode == 1 and "Verification Failure" in stderr:
            return (
                "sig-invalid",
                f"WARNING: OpenSSL signature verification failed for <code>{sig_name}</code>!",
            )
        return (
            "sig-unknown",
            f"OpenSSL verification error for <code>{sig_name}</code>: {html.escape(stderr or f'exit {res.returncode}')}",
        )
    except Exception as exc:
        return ("sig-unknown", f"Signature verification error: {html.escape(str(exc))}")


def parse_sha256sums(target_dir: str) -> dict[str, str]:
    sums_file = os.path.join(target_dir, "sha256sums")
    logger.debug("checksums=%s", sums_file)
    checksums: dict[str, str] = {}
    if not os.path.isfile(sums_file):
        return checksums

    try:
        with open(sums_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split()
                logger.debug("checksum line=%s", parts)
                if len(parts) >= 2:
                    checksums[parts[-1].lstrip("*")] = parts[0]
    except OSError as exc:
        logger.debug("Failed reading sha256sums: %s", exc)
    return checksums


def parse_profiles(target_dir: str) -> dict[str, tuple[str, str]]:
    profiles_file = os.path.join(target_dir, "profiles.json")
    logger.debug("profiles=%s", profiles_file)
    file_meta: dict[str, tuple[str, str]] = {}
    if not os.path.isfile(profiles_file):
        logger.debug("Failed to find %s.", profiles_file)
        return file_meta

    try:
        with open(profiles_file, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        logger.debug("Failed parsing profiles.json: %s", exc)
        return file_meta

    for profile in data.get("profiles", {}).values():
        titles = []
        for t in profile.get("titles", []):
            if "title" in t:
                titles.append(t["title"])
            else:
                label = " ".join(
                    part
                    for part in (t.get("vendor", ""), t.get("model", ""), t.get("variant", ""))
                    if part
                ).strip()
                logger.debug("label=%s", label)
                if label:
                    titles.append(label)
        device_label = " / ".join(titles)
        logger.debug("device_label=%s", device_label)
        for img in profile.get("images", []):
            fname = img.get("name")
            if fname:
                file_meta[fname] = (device_label, img.get("type", ""))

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


def infer_target_label(req_path: str, prefix: str) -> str:
    parts = [p for p in req_path.split("/") if p]
    if len(parts) >= 2 and parts[-2] == "targets":
        return parts[-1]
    if len(parts) >= 2 and "targets" in parts:
        idx = parts.index("targets")
        if idx + 1 < len(parts):
            return "/".join(parts[idx + 1 :])
    m = re.match(r"^openwrt-(?:[\d.]+|snapshot-[^-]+-[^-]+)-([^-]+-[^-]+)-$", prefix)
    if m:
        return m.group(1).replace("-", "/")
    return req_path.strip("/") or "root"

def print_head(req_path: str) -> list:
    out = []
    out.append(
        "<head>\n"
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta charset="utf-8">\n'
        f"<title>Index of {html.escape(req_path)}</title>\n"
        f'<link rel="preconnect" href="https://fonts.googleapis.com">\n'
        f'<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
        # FIXME(JEFF): Add font(s) in from dir-index.css, style.css
        f'<link href="https://fonts.googleapis.com/css2?family=Roboto:ital,wght@0,100..900;1,100..900&display=swap" rel="stylesheet">\n'
    )

    has_dir_css = os.path.isfile(CSS_ABS_PATH)
    has_main_css = os.path.isfile(CSS_MAIN_PATH)
    if has_dir_css:
        out.append(f'<link rel="stylesheet" href="{html.escape(CSS_INLINE_FILE)}">\n')
    # heart icon
    if has_main_css:
        out.append(f'<link rel="stylesheet" href="{html.escape(CSS_INLINE_MAIN)}">\m')
    # /style.css from downloads.openwrt.org/
    out.append(f'<link rel="stylesheet" href="{html.escape(CSS_INLINE_STYLE)}">\n')
    # default inline CSS (this file)
    if not (has_dir_css or has_main_css):
        out.append(f"<style>{DEFAULT_CSS}</style>\n")

    out.append("</head>\n")

    return "\n".join(out)

def print_header() -> list:
    out = []
    out.append(
        f'<!-- This directory index page is auto-generated by dir-index.py -->\n'
        f'<!-- Do not edit this file -->\n'
        f'<header>\n'
        f'<div>\n'
        f'<img src="{HTML_LOGO_ASSET_PATH}" alt="Logo">\n'
        f'<div style="flex-grow: 1; text-align: left;">\n'
        f'<h1>Download OpenWrt Firmware</h1>\n'
        f'<section>\n'
        f'<p class="note">\n'
        f'This is not an official OpenWRT mirror, nor is it afilliated with\n'
        f'the OpenWRT project in any way. This index supplies firmware images\n'
        f'with the following patchsets applied: <a href="https://github.com/egc112/Broadcom.git" target="_blank">bcm53xx-performance-kit</a> from the <strong>Firmware-5-december</strong> git branch.\n'
        f'</p>\n'
        f'</section>\n'
        f'</div>\n'
        f'</div>\n'
        f'</header>\n'
    )
    return "\n".join(out)

def print_body(req_path) -> list:
    out = []
    out.append(
        "<body>\n"
    )
    return "\n".join(out)

def print_footer() -> list:
    out = []
    out.append("<footer>\n")
    out.append('<p>Made with <span class="icon-heart pink">love</span> by Jeffrey Carpenter</p>\n')
    out.append('<p>The script that generates this page lives at <a href="https://github.com/i8degrees-dockerfiles/openwrt-repo.git" target="_blank">openwrt-repo.git</a></p>\n')
    out.append('<p>Inspired by OpenWRT\'s <code>dir-index.cgi</code> script authored by <a href="https://github.com/richb-hanover/LEDE_Download_Index_Page.git" target="_blank">richb-hanover</a></p>\n')
    out.append("</footer>\n")
    return "\n".join(out)

def render_page(
    req_path: str,
    entries: list[dict],
    checksums: dict[str, str],
    profiles: dict[str, tuple[str, str]],
    sig_status: tuple[str, str] | None,
) -> bytes:
    images: list[tuple[dict, str]] = []
    supp: list[dict] = []
    prefixes: set[str] = set()

    for item in entries:
        name = item.get("name", "")
        itype = item.get("type", "")
        m = IMG_RE.match(name) if itype == "file" else None
        if m and not name.endswith((".manifest", ".json")):
            prefixes.add(m.group(1))
            images.append((item, m.group(2)))
        else:
            supp.append(item)

    prefix = next(iter(prefixes)) if len(prefixes) == 1 else ""
    target_label = infer_target_label(req_path, prefix)
    has_profiles = bool(profiles)

    images.sort(
        key=lambda x: (profiles.get(x[0]["name"], ("~", ""))[0].lower(), x[1])
    )
    supp.sort(
        key=lambda x: (0 if x.get("type") == "directory" else 1, x.get("name", ""))
    )

    out = [
        "<!DOCTYPE html>\n",
        '<html lang="en">\n',
        f'{print_head(req_path)}',
        f'{print_body(req_path)}',
        f"<h1>Index of {build_breadcrumbs(req_path)}</h1>\n"
        f'{print_header()}\n'
    ]

    if sig_status:
        css_cls, msg = sig_status
        out.append(f'<div class="sig-box {css_cls}">{msg}</div>')

    logger.debug("target_label=%s images=%d", target_label, len(images))
    if images:
        escaped_target = html.escape(target_label)
        out.append("<h2>Image Files</h2>")
        out.append(
            f"<p>These are the image files for the <strong>{escaped_target}</strong> target. "
            "Check that the sha256sums of the file you downloaded matches the sha256sums below.</p>"
        )
        if prefix:
            out.append(
                '<i class="note">Shortened image file names below have the same prefix:'
                f" <code>{html.escape(prefix)}...</code></i>"
            )
        device_col = "<th>Device</th><th>Type</th>" if has_profiles else ""
        out.append(
            f"<table><thead><tr>{device_col}"
            "<th class='n'>Image for your Device</th><th>sha256sums</th><th class='n'>File "
            "Size</th><th class='d'>Date</th></tr></thead><tbody>"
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
                f'<td class="n"><a href="{quote(fname)}">{html.escape(short_name)}</a></td>'
                f'<td class="sh mono">{sha}</td><td>{size}</td><td>{mtime}</td></tr>'
            )
        out.append("</tbody></table>")

    out.append("<h2>Supplementary Files</h2>")
    out.append(
        f"<p>These are supplementary resources for the <strong>{html.escape(target_label)}</strong> target. "
        "They include build tools, the imagebuilder, sha256sums, GPG/OpenSSL signature files, "
        "and other useful files.</p>"
    )
    out.append(
        "<table><thead><tr class='n'>"
        "<th class='s'>Filename</th><th class='sh'>sha256sums</th><th class='n'>File Size</th><th class='d'>Date</th>"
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
            f'<td class="mono sh">{sha}</td><td class="n">{size}</td><td class="d">{mtime}</td></tr>'
        )

    out.append("</tbody></table>")
    out.append(f'{print_footer()}')
    out.append("</body></html>")
    return "\n".join(out).encode("utf-8")

def _cache_get(key: tuple[str, float]) -> bytes | None:
    val = PAGE_CACHE.get(key)
    if val is not None:
        PAGE_CACHE.move_to_end(key)
    return val


def _cache_put(key: tuple[str, float], body: bytes) -> None:
    PAGE_CACHE[key] = body
    PAGE_CACHE.move_to_end(key)
    while len(PAGE_CACHE) > MAX_CACHE_ENTRIES:
        PAGE_CACHE.popitem(last=False)


def application(environ, start_response):
    raw_path = environ.get("PATH_INFO", "/")
    req_path = unquote(raw_path)
    if not req_path.endswith("/"):
        req_path += "/"

    web_root_real = os.path.realpath(WEB_ROOT)
    rel_path = req_path.lstrip("/")
    target_dir = os.path.realpath(os.path.join(web_root_real, rel_path))
    logger.debug("target_dir=%s", target_dir)

    try:
        in_root = os.path.commonpath([web_root_real, target_dir]) == web_root_real
    except ValueError:
        in_root = False

    if not in_root or not os.path.isdir(target_dir):
        start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8")])
        return [b"404 Not Found"]

    cache_key = (target_dir, get_dir_fingerprint(target_dir))
    body = _cache_get(cache_key)

    if body is None:
        encoded_path = "/".join(quote(p) for p in req_path.split("/"))
        try:
            with urllib.request.urlopen(
                f"{NGINX_INTERNAL_URL}{encoded_path}", timeout=2
            ) as resp:
                if getattr(resp, "status", 200) != 200:
                    raise urllib.error.HTTPError(
                        resp.url, resp.status, "Upstream error", resp.headers, None
                    )
                entries = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.warning("Failed to read Nginx autoindex for %s: %s", req_path, exc)
            start_response(
                "502 Bad Gateway", [("Content-Type", "text/plain; charset=utf-8")]
            )
            return [b"502 Bad Gateway: Failed to read Nginx autoindex"]

        checksums = parse_sha256sums(target_dir)
        profiles = parse_profiles(target_dir)
        sig_status = verify_openssl_signature(target_dir)
        logger.debug("profiles=%d sig_status=%s dir=%s", len(profiles), sig_status, target_dir)

        body = render_page(req_path, entries, checksums, profiles, sig_status)
        _cache_put(cache_key, body)

    start_response(
        "200 OK",
        [
            ("Content-Type", "text/html; charset=utf-8"),
            ("Content-Length", str(len(body))),
        ],
    )
    return [body]

