#!/usr/bin/env python3
"""
Scans ALL 277 entries in manifest.json and inspects the interior of every
.zip and .tarib archive (config.ini keys & values, TARIBDAT version/entries,
payload.zip file extensions & top-level folders, non-tarib archives, etc.)
so we know 100% of every installation pattern across the entire catalog.
"""

from __future__ import annotations

import collections
import concurrent.futures
import json
import os
import struct
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "manifest.json"
USER_AGENT = "FrameShift-Arabic-Audit/1.0"
MAX_WORKERS = 12


def download_temp(url: str, dest: Path) -> None:
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=90) as resp, dest.open("wb") as out:
                while True:
                    chunk = resp.read(131072)
                    if not chunk:
                        break
                    out.write(chunk)
            return
        except Exception:
            if attempt == 2:
                raise
            time.sleep(2 * (attempt + 1))


def parse_tarib_bytes(tarib_path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"valid_taribdat": False}
    with tarib_path.open("rb") as f:
        magic = f.read(8)
        if magic != b"TARIBDAT":
            info["magic_hex"] = magic.hex()
            return info
        ver, count = struct.unpack("<II", f.read(8))
        info["valid_taribdat"] = True
        info["version"] = ver
        info["entry_count"] = count
        entries = {}
        for _ in range(count):
            (nlen,) = struct.unpack("<I", f.read(4))
            name = f.read(nlen).decode("utf-8", errors="replace")
            ofs, sz = struct.unpack("<QQ", f.read(16))
            entries[name.lower()] = (name, ofs, sz)
        info["tarib_entries"] = sorted(entries.keys())

        if "config.ini" in entries:
            _, ofs, sz = entries["config.ini"]
            f.seek(ofs)
            raw_cfg = f.read(sz).decode("utf-8-sig", errors="replace")
            cfg_dict = {}
            for line in raw_cfg.splitlines():
                t = line.strip()
                if not t or t.startswith("#") or t.startswith(";"):
                    continue
                if "=" in t:
                    k, v = t.split("=", 1)
                    k = k.strip()
                    v = v.strip()
                    if v:
                        cfg_dict[k] = v
            info["config"] = cfg_dict

        if "payload.zip" in entries:
            _, ofs, sz = entries["payload.zip"]
            f.seek(ofs)
            fd, ptmp = tempfile.mkstemp(suffix=".zip")
            os.close(fd)
            p_path = Path(ptmp)
            try:
                rem = sz
                with p_path.open("wb") as out:
                    while rem > 0:
                        chunk = f.read(min(131072, rem))
                        if not chunk:
                            break
                        out.write(chunk)
                        rem -= len(chunk)
                with zipfile.ZipFile(p_path, "r") as zf:
                    names = [zi.filename.replace("\\", "/") for zi in zf.infolist() if not zi.is_dir()]
                exts = sorted({Path(n).suffix.lower() for n in names if Path(n).suffix})
                top_dirs = sorted({n.split("/")[0] for n in names if "/" in n})
                special = [
                    n for n in names
                    if n.lower().startswith("tarib_")
                    or ".tarib" in n.lower()
                    or n.lower().endswith((".xdelta", ".vcdiff", ".bps", ".ips", ".patch", ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".dll", ".asi", ".ini", ".py", ".sh"))
                ]
                info["payload_file_count"] = len(names)
                info["payload_exts"] = exts
                info["payload_top_dirs"] = top_dirs[:15]
                info["payload_special_sample"] = special[:10]
                info["payload_special_count"] = len(special)
                info["payload_sample"] = names[:5]
            finally:
                p_path.unlink(missing_ok=True)
    return info


def audit_one(entry: dict[str, Any]) -> dict[str, Any]:
    gid = entry.get("id", "unknown")
    url = entry.get("downloadUrl", "")
    atype = entry.get("archiveType", "")
    res: dict[str, Any] = {
        "id": gid,
        "name": entry.get("name", gid),
        "archiveType": atype,
        "installSubdir": entry.get("installSubdir", ""),
    }
    fd, tmp_name = tempfile.mkstemp(prefix=f"aud_{gid}_", suffix=".zip")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        download_temp(url, tmp_path)
        with zipfile.ZipFile(tmp_path, "r") as zf:
            outer_names = [zi.filename.replace("\\", "/") for zi in zf.infolist() if not zi.is_dir()]
            res["outer_files"] = outer_names
            taribs = [n for n in outer_names if n.lower().endswith(".tarib")]
            if len(taribs) == 1:
                fd2, t_name = tempfile.mkstemp(suffix=".tarib")
                os.close(fd2)
                t_path = Path(t_name)
                try:
                    with zf.open(taribs[0], "r") as src, t_path.open("wb") as dst:
                        while True:
                            ch = src.read(131072)
                            if not ch:
                                break
                            dst.write(ch)
                    res["tarib"] = parse_tarib_bytes(t_path)
                finally:
                    t_path.unlink(missing_ok=True)
            else:
                res["tarib_count"] = len(taribs)
    except Exception as exc:
        res["error"] = str(exc)
    finally:
        tmp_path.unlink(missing_ok=True)
    return res


def main() -> None:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8-sig"))
    games = manifest["games"]
    print(f"Auditing all {len(games)} games...")

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futs = [pool.submit(audit_one, g) for g in games]
        done = 0
        for f in concurrent.futures.as_completed(futs):
            results.append(f.result())
            done += 1
            if done % 50 == 0 or done == len(games):
                print(f"Progress: {done}/{len(games)}")

    # Aggregate statistics
    config_keys = collections.Counter()
    non_standard_cfg: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)
    STANDARD_KEYS = {
        "Brand", "GameName", "Subtitle", "Note", "DoneMessage",
        "SteamAppId", "GogId", "FolderNames", "CheckFiles", "ProcessNames",
        "InstallSubdir", "SiteSlug", "MarkerFile",
    }

    tarib_versions = collections.Counter()
    tarib_entry_names = collections.Counter()
    all_exts = collections.Counter()
    non_tarib_games = []
    tarib_patch_games = []
    tarib_dir_games = []
    xdelta_games = []
    exe_in_payload = []
    dll_in_payload = []
    install_subdir_values = collections.Counter()
    errors = []

    for r in sorted(results, key=lambda x: x["id"]):
        if "error" in r:
            errors.append((r["id"], r["error"]))
            continue
        t = r.get("tarib")
        if not t:
            non_tarib_games.append((r["id"], r["archiveType"], r.get("outer_files", [])[:5]))
            continue
        if not t.get("valid_taribdat"):
            non_tarib_games.append((r["id"], "INVALID_TARIBDAT", t.get("magic_hex")))
            continue
        tarib_versions[t.get("version")] += 1
        for en in t.get("tarib_entries", []):
            tarib_entry_names[en] += 1
        cfg = t.get("config", {})
        for k, v in cfg.items():
            config_keys[k] += 1
            if k not in STANDARD_KEYS:
                non_standard_cfg[k].append((r["id"], v[:120]))
        if "InstallSubdir" in cfg:
            install_subdir_values[cfg["InstallSubdir"]] += 1
        exts = t.get("payload_exts", [])
        for e in exts:
            all_exts[e] += 1
        top_dirs = t.get("payload_top_dirs", [])
        if ".tarib_patch" in exts:
            tarib_patch_games.append(r["id"])
        if any(d.lower().startswith("tarib_") for d in top_dirs):
            tarib_dir_games.append((r["id"], [d for d in top_dirs if d.lower().startswith("tarib_")]))
        if any(e in (".xdelta", ".vcdiff", ".bps", ".ips", ".patch") for e in exts):
            xdelta_games.append((r["id"], [e for e in exts if e in (".xdelta", ".vcdiff", ".bps", ".ips", ".patch")]))
        if any(e in (".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msi") for e in exts):
            exe_in_payload.append((r["id"], t.get("payload_special_sample", [])))
        if ".dll" in exts or ".asi" in exts:
            dll_in_payload.append((r["id"], [x for x in t.get("payload_special_sample", []) if x.lower().endswith((".dll", ".asi"))][:5]))

    print("\n================ AUDIT REPORT ================")
    print(f"Total audited: {len(results)}, Errors: {len(errors)}")
    if errors:
        print("ERRORS:", errors[:20])
    print("\nTARIBDAT versions:", dict(tarib_versions))
    print("TARIBDAT internal entry names:", dict(tarib_entry_names))
    print("\nNon-TARIB / non-TARIBDAT games:", len(non_tarib_games))
    for x in non_tarib_games:
        print(" ", x)

    print("\nALL config.ini keys (non-empty count):")
    for k, c in config_keys.most_common():
        print(f"  {k}: {c}")

    print("\nNON-STANDARD / HOOK config.ini keys & games:")
    for k, items in sorted(non_standard_cfg.items()):
        print(f"  [{k}] ({len(items)} games):")
        for gid, val in items[:15]:
            print(f"    - {gid}: {val}")

    print(f"\n.tarib_patch games ({len(tarib_patch_games)}):", tarib_patch_games)
    print(f"\ntarib_* folder games ({len(tarib_dir_games)}):", tarib_dir_games)
    print(f"\n.xdelta/.patch games ({len(xdelta_games)}):", xdelta_games)
    print(f"\n.exe/.bat/.ps1 inside payload.zip ({len(exe_in_payload)}):")
    for x in exe_in_payload:
        print(" ", x)
    print(f"\n.dll/.asi inside payload.zip ({len(dll_in_payload)}):")
    for x in dll_in_payload[:30]:
        print(" ", x)

    print("\nTop 40 payload file extensions:")
    for e, c in all_exts.most_common(40):
        print(f"  {e}: {c}")

    # Save full JSON
    (ROOT / "audit_full.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
