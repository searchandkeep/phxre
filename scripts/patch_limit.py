import argparse, os, shutil, sys, hashlib

PATCHES = [
    (0x341becf, bytes([0x48, 0x83, 0x7F, 0x20, 0x04]), bytes([0x48, 0x83, 0x7F, 0x20, 0x7F]), "cmp limit 4->127 (render1)"),
    (0x341bed4, bytes([0x77, 0x04]), bytes([0x90, 0x90]), "NOP ja (render1)"),
    (0x342dbaf, bytes([0x8a, 0x82, 0xf8, 0x00, 0x00, 0x00]), bytes([0x31, 0xc0, 0x90, 0x90, 0x90, 0x90]), "xor al,al skip limit (render2)"),
    (0x342dd20, bytes([0x0f, 0x85, 0xe3, 0x00, 0x00, 0x00]), bytes([0xe9, 0xe4, 0x00, 0x00, 0x00, 0x90]), "jmp skip limit msg (render2)"),
    (0x342dc59, bytes([0x49, 0x8b, 0x5f, 0x40]), bytes([0x48, 0x31, 0xdb, 0x90]), "xor rbx,rbx (force not-at-limit)"),
    (0x13781458, b'Sorry, you can only add {maxNumAccounts, number} accounts.', b' ' * 58, "spaces Sorry message (copy 1)"),
    (0x14a1aecf, b'Sorry, you can only add {maxNumAccounts, number} accounts.', b' ' * 58, "spaces Sorry message (copy 2)"),
]

def find_binary():
    candidates = [
        os.path.expandvars(r"%LOCALAPPDATA%\DiscordPhoenix\app\Discord.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Discord\app\Discord.exe"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    ap = argparse.ArgumentParser(description="Patch Discord.exe to remove the 5-account limit")
    ap.add_argument("binary", nargs="?", default=None, help="Path to Discord.exe")
    ap.add_argument("--restore", action="store_true", help="Restore from .bak backup")
    ap.add_argument("--dry-run", action="store_true", help="Show what would change without writing")
    args = ap.parse_args()

    binary = args.binary or find_binary()
    if not binary or not os.path.isfile(binary):
        print("Discord.exe not found. Pass path as argument.", file=sys.stderr)
        sys.exit(1)

    bak = binary + ".bak"

    if args.restore:
        if not os.path.isfile(bak):
            print("No backup found at", bak, file=sys.stderr)
            sys.exit(1)
        shutil.copy2(bak, binary)
        print("Restored from", bak)
        return

    with open(binary, "rb") as f:
        data = bytearray(f.read())

    print("Binary : %s" % binary)
    print("SHA256 before : %s" % sha256_file(binary))

    all_patched = True
    for off, old, new, desc in PATCHES:
        actual = bytes(data[off:off + len(old)])
        if actual == new:
            print("  [already patched] %s @ 0x%x" % (desc, off))
        elif actual == old:
            all_patched = False
            print("  [to patch] %s @ 0x%x" % (desc, off))
        else:
            print("  [UNEXPECTED] %s @ 0x%x : %s" % (desc, off, actual.hex()), file=sys.stderr)
            sys.exit(1)

    if all_patched:
        print("All patches already applied.")
        return

    if args.dry_run:
        print("Dry run - no changes written.")
        return

    if not os.path.isfile(bak):
        shutil.copy2(binary, bak)
        print("Backup created: %s" % bak)

    for off, old, new, desc in PATCHES:
        actual = bytes(data[off:off + len(old)])
        if actual == old:
            data[off:off + len(old)] = new

    with open(binary, "wb") as f:
        f.write(data)
    print("SHA256 after  : %s" % sha256_file(binary))
    print("Patches applied successfully.")

if __name__ == "__main__":
    main()
