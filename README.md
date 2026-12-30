# FrameShift Arabic Patches Catalog

Official live catalog of Arabic game translations for **[FrameShift](https://github.com/berylm7/FrameShift)**.

Any game added to `manifest.json` here appears automatically inside the **تعريب الألعاب (Arabic Patches)** page in FrameShift — no app update required.

## How to add a new Arabic translation

1. Upload the patch archive (`.zip`, `.7z`, or `.pak`) to a GitHub Release in this repository.
2. Add an entry inside the `"games"` array in `manifest.json`:

```json
{
  "id": "silent-hill-2",
  "name": "SILENT HILL 2",
  "steamAppId": "2124490",
  "coverUrl": "https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/2124490/header.jpg",
  "translator": "اسم فريق التعريب",
  "sourceUrl": "https://...",
  "version": "1.0",
  "notes": "تعريب كامل للقوائم والنصوص",
  "downloadUrl": "https://github.com/berylm7/FrameShift-Arabic/releases/download/v1/sh2-ar.zip",
  "sha256": "",
  "installSubdir": "auto_ue_mods",
  "archiveType": "zip"
}
```

### Field Reference
- `installSubdir`:
  - `""` — extracts to the game root folder
  - `"auto_ue_mods"` — automatically locates `<Game>\Content\Paks\~mods` for Unreal Engine games
  - Or any exact relative path inside the game folder (e.g. `"SHProto\\Content\\Paks\\~mods"`)
- `archiveType`: `"zip"`, `"7z"`, or `"pak"`
- `sha256`: optional SHA-256 checksum for integrity verification (recommended)
