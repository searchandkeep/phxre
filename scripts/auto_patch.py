import argparse, os, subprocess, sys
import patch_limit

def find_discord():
    candidates = [
        os.path.expandvars(r"%LOCALAPPDATA%\DiscordPhoenix\app\Discord.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Discord\app\Discord.exe"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None

def is_patched(binary):
    with open(binary, "rb") as f:
        f.seek(patch_limit.PATCH_OFFSET)
        return f.read(5) == patch_limit.PATCH_NEW

def main():
    ap = argparse.ArgumentParser(description="Auto-patch Discord.exe limit then launch")
    ap.add_argument("--no-launch", action="store_true", help="Patch only, do not launch")
    ap.add_argument("--binary", default=None, help="Path to Discord.exe")
    args = ap.parse_args()

    binary = args.binary or find_discord()
    if not binary or not os.path.isfile(binary):
        print("Discord.exe not found.", file=sys.stderr)
        sys.exit(1)

    if not is_patched(binary):
        print("Limit patch not applied. Applying...")
        # call patch_limit logic
        import shutil
        bak = binary + ".bak"
        with open(binary, "rb") as f:
            data = bytearray(f.read())
        off = patch_limit.PATCH_OFFSET
        old = patch_limit.PATCH_OLD
        new = patch_limit.PATCH_NEW
        if bytes(data[off:off+5]) != old:
            if bytes(data[off:off+5]) == new:
                print("Already patched.")
            else:
                print("Unexpected bytes, aborting.", file=sys.stderr)
                sys.exit(1)
        else:
            if not os.path.isfile(bak):
                shutil.copy2(binary, bak)
            data[off:off+5] = new
            with open(binary, "wb") as f:
                f.write(data)
            print("Patch applied.")
    else:
        print("Limit patch already applied.")

    if not args.no_launch:
        print("Launching Discord...")
        subprocess.Popen([binary], close_fds=True)
        print("Launched.")

if __name__ == "__main__":
    main()
