#!/usr/bin/env python3
"""
Syncs outer ZIP SHA-256 hashes in manifest.json whenever upstream translation
data (.tarib) is updated, while strictly verifying that the pinned inner
installer executable (installerExeSha256) has NOT changed.

- Uses ETag + Content-Length caching (.github/etags.json) so routine runs finish
  in a few seconds using lightweight HEAD requests.
- Streams downloads to temp files so even large archives use minimal RAM.
- Never auto-accepts a changed installerExeSha256; reports those for manual
  security review instead.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import posixpath
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "manifest.json"
ETAGS_PATH = ROOT / ".github" / "etags.json"
REPORT_PATH = ROOT / "sync_report.json"

USER_AGENT = "FrameShift-Arabic-HashSync/1.0"
MAX_WORKERS = 12
TIMEOUT_SECS = 60
RETRIES = 3


def http_head(url: str) -> tuple[str, str]:
    last_err: Exception | None = None
    for attempt in range(RETRIES):
        try:
            req = urllib.request.Request(
                url, method="HEAD", headers={"User-Agent": USER_AGENT}
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                etag = (resp.headers.get("ETag") or "").strip()
                cl = (resp.headers.get("Content-Length") or "").strip()
                return etag, cl
        except Exception as exc:
            last_err = exc
            if attempt + 1 < RETRIES:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"HEAD failed: {last_err}")


def download_and_hash(url: str, dest: Path) -> tuple[str, str, str]:
    """Stream-downloads URL to dest while computing SHA-256. Returns (sha256, etag, content_len)."""
    last_err: Exception | None = None
    for attempt in range(RETRIES):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECS) as resp:
                etag = (resp.headers.get("ETag") or "").strip()
                cl = (resp.headers.get("Content-Length") or "").strip()
                h = hashlib.sha256()
                total = 0
                with dest.open("wb") as out:
                    while True:
                        chunk = resp.read(131072)
                        if not chunk:
                            break
                        out.write(chunk)
                        h.update(chunk)
                        total += len(chunk)
                return h.hexdigest().upper(), etag, cl or str(total)
        except Exception as exc:
            last_err = exc
            if attempt + 1 < RETRIES:
                time.sleep(2.0 * (attempt + 1))
    raise RuntimeError(f"GET failed: {last_err}")


def normalize_zip_rel(name: str) -> str:
    norm = name.replace("\\", "/").lstrip("/")
    return posixpath.normpath(norm)


def hash_inner_exe(zip_path: Path, specified_exe: str | None) -> tuple[str, str]:
    """Hashes the configured (or sole) .exe inside zip_path without writing it to disk."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        files = [
            info
            for info in zf.infolist()
            if not info.is_dir() and info.filename.strip()
        ]
        target_info = None
        spec = (specified_exe or "").strip()
        if spec:
            want = normalize_zip_rel(spec).lower()
            for info in files:
                if normalize_zip_rel(info.filename).lower() == want:
                    target_info = info
                    break
            if target_info is None:
                raise RuntimeError(f"Configured installerExe not found in ZIP: {spec}")
        else:
            exes = [
                info
                for info in files
                if normalize_zip_rel(info.filename).lower().endswith(".exe")
            ]
            if len(exes) == 1:
                target_info = exes[0]
            else:
                raise RuntimeError(
                    f"Expected 1 .exe in ZIP when installerExe is unset, found {len(exes)}"
                )

        h = hashlib.sha256()
        with zf.open(target_info, "r") as stream:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return target_info.filename, h.hexdigest().upper()


def process_entry(
    entry: dict[str, Any], cached: dict[str, Any] | None, force_full: bool
) -> dict[str, Any]:
    game_id = entry.get("id", "unknown")
    name = entry.get("name", game_id)
    url = (entry.get("downloadUrl") or "").strip()
    archive_type = (entry.get("archiveType") or "").strip().lower()
    expected_zip = (entry.get("sha256") or "").strip().upper()
    expected_exe = (entry.get("installerExeSha256") or "").strip().upper()

    if not url.startswith("https://"):
        return {"id": game_id, "status": "skipped", "reason": "non-https url"}

    try:
        head_etag, head_cl = http_head(url)
    except Exception as exc:
        return {"id": game_id, "name": name, "status": "error", "error": str(exc)}

    # Fast skip when ETag + Content-Length + manifest hash all match last verified state
    if (
        not force_full
        and cached
        and head_etag
        and cached.get("etag") == head_etag
        and (not head_cl or cached.get("contentLength") == head_cl)
        and cached.get("sha256", "").upper() == expected_zip
        and (not expected_exe or cached.get("installerExeSha256", "").upper() == expected_exe)
    ):
        return {
            "id": game_id,
            "status": "unchanged_cached",
            "cache": cached,
        }

    # Download & verify
    fd, tmp_name = tempfile.mkstemp(prefix=f"fs_{game_id}_", suffix=".bin")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        actual_zip, get_etag, get_cl = download_and_hash(url, tmp_path)
        final_etag = get_etag or head_etag
        final_cl = get_cl or head_cl

        is_installer_zip = archive_type in ("installer", "exe") and url.lower().endswith(".zip")
        actual_exe = ""
        if is_installer_zip:
            _, actual_exe = hash_inner_exe(tmp_path, entry.get("installerExe"))

            # Security gate: NEVER auto-update if inner installer .exe changed
            if expected_exe and actual_exe != expected_exe:
                return {
                    "id": game_id,
                    "name": name,
                    "url": url,
                    "status": "exe_changed_blocked",
                    "expectedExe": expected_exe,
                    "actualExe": actual_exe,
                    "expectedZip": expected_zip,
                    "actualZip": actual_zip,
                }

        new_cache = {
            "etag": final_etag,
            "contentLength": final_cl,
            "sha256": actual_zip,
            "installerExeSha256": actual_exe,
        }

        if expected_zip != actual_zip:
            # Only auto-update installer entries whose inner EXE matched (or had none)
            if is_installer_zip:
                return {
                    "id": game_id,
                    "name": name,
                    "status": "updated",
                    "oldSha256": expected_zip,
                    "newSha256": actual_zip,
                    "cache": new_cache,
                }
            else:
                return {
                    "id": game_id,
                    "name": name,
                    "url": url,
                    "status": "non_installer_mismatch",
                    "oldSha256": expected_zip,
                    "newSha256": actual_zip,
                }

        return {
            "id": game_id,
            "status": "verified",
            "cache": new_cache,
        }
    except Exception as exc:
        return {"id": game_id, "name": name, "status": "error", "error": str(exc)}
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def main() -> int:
    force_full = os.environ.get("FORCE_FULL_SYNC", "").lower() in ("1", "true", "yes")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8-sig"))
    games: list[dict[str, Any]] = manifest.get("games", [])

    etags: dict[str, Any] = {}
    if ETAGS_PATH.is_file():
        try:
            etags = json.loads(ETAGS_PATH.read_text(encoding="utf-8"))
        except Exception:
            etags = {}

    print(f"Checking {len(games)} catalog entries (force_full={force_full})...")

    results: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        future_map = {
            pool.submit(process_entry, g, etags.get(g.get("id", "")), force_full): g.get("id", "")
            for g in games
        }
        done = 0
        for fut in concurrent.futures.as_completed(future_map):
            res = fut.result()
            results[res["id"]] = res
            done += 1
            if done % 50 == 0 or done == len(games):
                print(f"Progress: {done}/{len(games)}")

    updated: list[dict[str, Any]] = []
    exe_alerts: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    cached_hits = 0
    verified_count = 0

    new_etags: dict[str, Any] = dict(etags)
    manifest_changed = False

    for g in games:
        gid = g.get("id", "")
        res = results.get(gid)
        if not res:
            continue
        st = res["status"]
        if st == "unchanged_cached":
            cached_hits += 1
        elif st == "verified":
            verified_count += 1
            new_etags[gid] = res["cache"]
        elif st == "updated":
            g["sha256"] = res["newSha256"]
            new_etags[gid] = res["cache"]
            manifest_changed = True
            updated.append(res)
        elif st == "exe_changed_blocked":
            exe_alerts.append(res)
        elif st in ("error", "non_installer_mismatch"):
            errors.append(res)

    if manifest_changed:
        manifest["updatedAt"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        MANIFEST_PATH.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    ETAGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    if new_etags != etags or not ETAGS_PATH.is_file():
        ETAGS_PATH.write_text(
            json.dumps(new_etags, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    report = {
        "total": len(games),
        "cachedHits": cached_hits,
        "verified": verified_count,
        "updatedCount": len(updated),
        "exeAlertCount": len(exe_alerts),
        "errorCount": len(errors),
        "updated": [
            {
                "id": u["id"],
                "name": u["name"],
                "oldSha256": u["oldSha256"],
                "newSha256": u["newSha256"],
            }
            for u in updated
        ],
        "exeAlerts": exe_alerts,
        "errors": errors,
    }
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if exe_alerts:
        alert_lines = [
            "Automatic hash sync blocked updating the following entries because the **inner installer `.exe` SHA-256 changed**.",
            "",
            "Please inspect the new installer executable before updating `installerExeSha256` and `sha256` in `manifest.json`:",
            "",
        ]
        for a in exe_alerts:
            alert_lines.append(f"- **{a['name']}** (`{a['id']}`)")
            alert_lines.append(f"  - URL: {a['url']}")
            alert_lines.append(f"  - Expected EXE SHA-256: `{a['expectedExe']}`")
            alert_lines.append(f"  - Actual EXE SHA-256: `{a['actualExe']}`")
            alert_lines.append(f"  - Actual ZIP SHA-256: `{a['actualZip']}`")
        (ROOT / "exe_alerts.md").write_text("\n".join(alert_lines) + "\n", encoding="utf-8")

    summary_lines = [
        "## FrameShift Arabic Hash Sync Summary",
        f"- **Total games:** {len(games)}",
        f"- **Skipped (ETag unchanged):** {cached_hits}",
        f"- **Verified unchanged:** {verified_count}",
        f"- **Auto-updated (`.tarib` updated, inner `.exe` verified identical):** {len(updated)}",
        f"- **Security alerts (inner `.exe` changed — blocked):** {len(exe_alerts)}",
        f"- **Errors:** {len(errors)}",
    ]
    if updated:
        summary_lines.append("\n### Updated Entries")
        for u in updated:
            summary_lines.append(
                f"- `{u['id']}` ({u['name']}): `{u['oldSha256'][:12]}...` -> `{u['newSha256'][:12]}...`"
            )
    if exe_alerts:
        summary_lines.append("\n### Security Alerts (Inner EXE Changed)")
        for a in exe_alerts:
            summary_lines.append(
                f"- `{a['id']}` ({a['name']}): expected EXE `{a['expectedExe'][:12]}...`, got `{a['actualExe'][:12]}...`"
            )
    if errors:
        summary_lines.append("\n### Errors")
        for e in errors[:20]:
            summary_lines.append(f"- `{e['id']}`: {e.get('error') or e.get('status')}")

    summary_text = "\n".join(summary_lines)
    print(summary_text)
    gh_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as sf:
            sf.write(summary_text + "\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
