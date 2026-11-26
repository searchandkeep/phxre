import argparse, os, sqlite3, sys

def parse_args():
    ap = argparse.ArgumentParser(description="Inspect a Discord cache.sqlite (read-only)")
    ap.add_argument("db", nargs="?", default=None, help="Path to cache.sqlite")
    return ap.parse_args()

def find_db():
    candidates = [
        os.path.expandvars(r"%LOCALAPPDATA%\DiscordPhoenix\store"),
    ]
    for base in candidates:
        if os.path.isdir(base):
            for root, _, files in os.walk(base):
                for fn in files:
                    if fn == "cache.sqlite":
                        return os.path.join(root, fn)
    return None

def main():
    args = parse_args()
    db = args.db or find_db()
    if not db or not os.path.isfile(db):
        print("DB not found. Pass path as argument.", file=sys.stderr)
        sys.exit(1)
    con = sqlite3.connect("file:" + db + "?mode=ro", uri=True)
    cur = con.cursor()
    print("=== TABLES ===")
    tables = [r[0] for r in cur.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()]
    for name in tables:
        print("TABLE:", name)
        cols = [c[1] for c in cur.execute("PRAGMA table_info(%s)" % name).fetchall()]
        print("  cols:", cols)
        cnt = cur.execute('SELECT COUNT(*) FROM "%s"' % name).fetchone()[0]
        print("  rows:", cnt)
    print("\n=== META keys ===")
    if "meta" in tables:
        for (k,) in cur.execute("SELECT k FROM meta ORDER BY k"):
            print("  " + repr(k))
    print("\n=== PREFS keys ===")
    if "prefs" in tables:
        for (k,) in cur.execute("SELECT k FROM prefs ORDER BY k"):
            print("  " + repr(k))
    con.close()

if __name__ == "__main__":
    main()
