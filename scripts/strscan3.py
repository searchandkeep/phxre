import argparse, mmap, os, sys

def parse_args():
    ap = argparse.ArgumentParser(description="Scan a PE binary for security-relevant strings")
    ap.add_argument("binary", nargs="?", default=None, help="Path to Discord.exe (or any PE). Default: auto-detect")
    ap.add_argument("-o", "--output", default="strscan3.txt", help="Output file (default: strscan3.txt)")
    ap.add_argument("--max-hits", type=int, default=30)
    return ap.parse_args()

def find_binary():
    candidates = [
        os.path.expandvars(r"%LOCALAPPDATA%\DiscordPhoenix\app\Discord.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Discord\app\Discord.exe"),
        r"C:\Program Files\Discord\Discord.exe",
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None

PATTERNS = [
    b"CredWriteW", b"CredEnumerateW", b"CredDeleteW", b"CredFree", b"CredReadW",
    b"CryptProtectData", b"CryptUnprotectData", b"ProtectedData", b"wincred",
    b"dpapi", b"DPAPI", b"Authorization:", b"Bearer ", b"oauth2", b"token_type",
    b"client_secret", b"localStorage", b"GetToken", b"get_token", b"token.json",
    b"tokens.json", b"auth.json", b"discord_desktop_auth", b"mfa_ticket",
    b"login_token", b"StoredTokens", b"expires_at_ms", b"keyring", b"secret",
    b"keytar", b"secret_service", b"client_id", b"refresh_token",
]

def main():
    args = parse_args()
    binary = args.binary or find_binary()
    if not binary or not os.path.isfile(binary):
        print("Binary not found. Pass path as argument or set DISCORD_EXE.", file=sys.stderr)
        sys.exit(1)
    size = os.path.getsize(binary)
    lines = []
    summary = []
    with open(binary, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            for pat in PATTERNS:
                hits = []
                count = 0
                start = 0
                while True:
                    i = mm.find(pat, start)
                    if i == -1:
                        break
                    count += 1
                    if len(hits) < args.max_hits:
                        hits.append(i)
                    start = i + 1
                name = pat.decode("ascii", "replace")
                lines.append("=== %s : %d hit(s) ===" % (name, count))
                for off in hits:
                    lines.append("0x%x" % off)
                if count > len(hits):
                    lines.append("... %d offset(s) non listes" % (count - len(hits)))
                summary.append("%-24s %d  %s" % (name, count, " ".join("0x%x" % o for o in hits)))
        finally:
            mm.close()
    with open(args.output, "w", encoding="utf-8") as g:
        g.write("\n".join(lines))
    print("size=%d patterns=%d out=%s" % (size, len(PATTERNS), args.output))
    print("\n".join(summary))

if __name__ == "__main__":
    main()