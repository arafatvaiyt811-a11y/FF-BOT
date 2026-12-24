import base64
import compileall
import hashlib
import io
import os
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

from Crypto.Cipher import AES

_MAX_BUNDLE_BYTES = 16 * 1024 * 1024
_MAX_MEMBER_BYTES = 8 * 1024 * 1024
_MAX_LOGO_BYTES = 256 * 1024


def _fetch_bundle(url: str, token: str) -> bytes:
    if not url.startswith("https://"):
        raise RuntimeError("Invalid BOOT_URL scheme")
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "User-Agent": "runtime-loader/1.0",
        },
        method="GET",
    )
    deadline = time.time() + 120
    delay = 2.0
    last_err = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read(_MAX_BUNDLE_BYTES + 1)
                if len(data) > _MAX_BUNDLE_BYTES:
                    raise RuntimeError("Bundle exceeds size limit")
                return data
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise RuntimeError(f"Bundle authorization failed ({e.code})")
            last_err = f"HTTP {e.code}"
        except Exception as ex:
            last_err = type(ex).__name__
        time.sleep(delay)
        delay = min(10.0, delay * 1.4)
    raise RuntimeError(f"Could not fetch runtime bundle: {last_err}")


def _decrypt_bundle(blob: bytes, token: str) -> bytes:
    if len(blob) < 29:
        raise RuntimeError("Corrupted bundle payload")
    nonce = blob[:12]
    tag = blob[12:28]
    ct = blob[28:]
    key = hashlib.sha256(f"aura-bundle-v1:{token}".encode("utf-8")).digest()
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)


def _safe_extract_tar(tgz_bytes: bytes, dest_dir: str) -> None:
    root = os.path.realpath(dest_dir)
    total = 0
    with tarfile.open(fileobj=io.BytesIO(tgz_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            name = member.name.replace("\\", "/").lstrip("/")
            if not name or name.startswith("-") or ".." in name.split("/"):
                continue
            if not (member.isfile() or member.isdir()):
                continue
            if member.size < 0 or member.size > _MAX_MEMBER_BYTES:
                raise RuntimeError("Invalid archive member size")
            total += member.size
            if total > _MAX_BUNDLE_BYTES * 4:
                raise RuntimeError("Extracted bundle too large")
            target = os.path.realpath(os.path.join(root, name))
            if target != root and not target.startswith(root + os.sep):
                continue
            if member.isdir():
                os.makedirs(target, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    with src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out, length=65536)


def _write_brand_logo(app_dir: str) -> None:
    raw_b64 = os.environ.get("BRAND_LOGO_B64", "").strip()
    if not raw_b64 or len(raw_b64) > int(_MAX_LOGO_BYTES * 1.45):
        return
    try:
        logo = base64.b64decode(raw_b64, validate=True)
    except Exception:
        return
    if not logo or len(logo) > _MAX_LOGO_BYTES or logo[:3] != b"\xff\xd8\xff":
        return
    assets_dir = os.path.join(app_dir, "assets")
    os.makedirs(assets_dir, exist_ok=True)
    with open(os.path.join(assets_dir, "aura-brand-logo.jpg"), "wb") as lf:
        lf.write(logo)


def _compile_and_strip_sources(app_dir: str) -> str:
    compileall.compile_dir(app_dir, maxlevels=2, force=True, legacy=True, optimize=2, quiet=2)
    entry_pyc = os.path.join(app_dir, "app.pyc")
    if not os.path.isfile(entry_pyc):
        raise RuntimeError("Runtime compilation failed")
    for cur_root, dirs, files in os.walk(app_dir):
        for fn in files:
            if fn.endswith(".py"):
                try:
                    os.unlink(os.path.join(cur_root, fn))
                except OSError:
                    pass
        if "__pycache__" in dirs:
            shutil.rmtree(os.path.join(cur_root, "__pycache__"), ignore_errors=True)
            dirs.remove("__pycache__")
    return entry_pyc


def main() -> None:
    boot_url = os.environ.get("BOOT_URL", "").strip()
    boot_token = os.environ.get("BOOT_TOKEN", "").strip()
    if not boot_url or not boot_token:
        raise SystemExit("Missing runtime configuration")
    blob = _fetch_bundle(boot_url, boot_token)
    tgz = _decrypt_bundle(blob, boot_token)
    app_dir = tempfile.mkdtemp(prefix="rt_")
    try:
        os.chmod(app_dir, 0o700)
    except OSError:
        pass
    _safe_extract_tar(tgz, app_dir)
    _write_brand_logo(app_dir)
    entry = _compile_and_strip_sources(app_dir)
    os.chdir(app_dir)
    os.environ.pop("BOOT_TOKEN", None)
    os.environ.pop("BRAND_LOGO_B64", None)
    os.execv(sys.executable, [sys.executable, "-OO", "-u", entry])


if __name__ == "__main__":
    main()
