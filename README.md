# phxre

Reverse engineering notes for Discord Phoenix (client natif Rust/GPUI).

## Contents

- Account limit patch (5 -> 127)
- Token storage: Windows Credential Manager + DPAPI
- SQLite cache schema inspection

## Scripts

Located in `scripts/`. Requires Python 3.10+.

```bash
pip install -r requirements.txt
```

### strscan3.py - String scan

Scans the binary for security-relevant strings (Credential Manager APIs, DPAPI, OAuth2, StoredTokens, etc.).

```bash
python -I scripts/strscan3.py
python -I scripts/strscan3.py "C:\path\to\Discord.exe" -o out.txt
```

Auto-detects Discord.exe. Output: pattern names, hit counts and offsets only (no raw context).

### xref5.py - Cross-reference scan

Finds RIP-relative references (call/jmp/lea) to IAT entries and data targets in `.text`.

```bash
python -I scripts/xref5.py
python -I scripts/xref5.py "C:\path\to\Discord.exe" -o out.txt
```

### inspect_sqlite.py - SQLite schema inspection

Lists tables, columns and row counts of a Discord cache.sqlite (read-only).

```bash
python -I scripts/inspect_sqlite.py
python -I scripts/inspect_sqlite.py "C:\path\to\cache.sqlite"
```

### patch_limit.py - Remove 5-account limit

Patches Discord.exe to allow more than 5 accounts. Creates a `.bak` backup.
Applies 4 patches: render1 (cmp 4->127 + NOP ja), render2 (xor al,al + jmp skip msg).

```bash
python -I scripts/patch_limit.py --dry-run
python -I scripts/patch_limit.py
python -I scripts/patch_limit.py --restore
```

### auto_patch.py - Auto-patch on launch

Checks if patch is applied, applies if needed, then launches Discord.

```bash
python -I scripts/auto_patch.py
python -I scripts/auto_patch.py --no-launch
```

### token_tool.py - Token login & retrieval (sunbird format)

Retrieves tokens from Windows Credential Manager and exports in sunbird JSON format.

```bash
python -I scripts/token_tool.py retrieve -o accounts.json
python -I scripts/token_tool.py login --token "YOUR_TOKEN"
```

## Key findings

- Multi-account limit hardcoded: `cmp qword ptr [rdi+0x20], 4` at VA `0x341c8cf`
- Patch 1: file offset `0x341becf` -> `48 83 7F 20 7F` (limit 127)
- Patch 2: file offset `0x341bed4` -> `90 90` (NOP ja)
- Patch 3: file offset `0x342dbaf` -> `31 C0 90 90 90 90` (xor al,al skip limit)
- Patch 4: file offset `0x342dd20` -> `E9 E4 00 00 00 90` (jmp skip msg)
- Tokens stored in Windows Credential Manager (CredReadW/CredWriteW) with DPAPI encryption
- No file-based or WebView2 token storage