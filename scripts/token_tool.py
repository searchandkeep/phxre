import argparse, ctypes, json, os, sys, urllib.request
from ctypes import wintypes

advapi32 = ctypes.windll.advapi32
crypt32 = ctypes.windll.crypt32

class CREDENTIAL(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]

class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

def list_cred_targets():
    targets = []
    creds_ptr = ctypes.POINTER(ctypes.POINTER(CREDENTIAL))()
    count = wintypes.DWORD(0)
    ok = advapi32.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(creds_ptr))
    if not ok:
        return targets
    for i in range(count.value):
        c = creds_ptr[i].contents
        if c.TargetName and "discord" in c.TargetName.lower():
            targets.append(c.TargetName)
    advapi32.CredFree(creds_ptr)
    return targets

def extract_uid(target):
    # target like "123:token.com.discord..." or "multi:123:token.com.discord..."
    parts = target.split(":")
    if parts and parts[0] == "multi":
        return parts[1] if len(parts) > 1 else ""
    return parts[0] if parts else ""

def read_cred(target):
    cred_ptr = ctypes.POINTER(CREDENTIAL)()
    ok = advapi32.CredReadW(target, 1, 0, ctypes.byref(cred_ptr))
    if not ok:
        return None
    cred = cred_ptr.contents
    blob = bytes(cred.CredentialBlob[:cred.CredentialBlobSize])
    username = cred.UserName
    advapi32.CredFree(cred_ptr)
    try:
        token = blob.decode("utf-16-le").rstrip("\x00")
        if token and len(token) > 20:
            return token, username
    except Exception:
        pass
    try:
        in_blob = DATA_BLOB(len(blob), (ctypes.c_ubyte * len(blob))(*blob))
        out_blob = DATA_BLOB()
        if crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
            dec = bytes(out_blob.pbData[:out_blob.cbData])
            crypt32.LocalFree(out_blob.pbData)
            for enc in ("utf-8", "utf-16-le"):
                try:
                    token = dec.decode(enc).rstrip("\x00")
                    if token and len(token) > 20:
                        return token, username
                except Exception:
                    pass
    except Exception:
        pass
    return None

def verify_token(token):
    try:
        req = urllib.request.Request(
            "https://discord.com/api/v10/users/@me",
            headers={"Authorization": token, "User-Agent": "DiscordBot (test, 1.0)"})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read())
            return data.get("id"), data.get("username")
    except Exception as e:
        return None, str(e)

def cmd_retrieve(args):
    targets = list_cred_targets()
    if not targets:
        print("No Discord credentials found in Credential Manager.")
        return
    accounts = []
    seen = set()
    for t in targets:
        uid = extract_uid(t)
        if uid in seen:
            continue
        seen.add(uid)
        res = read_cred(t)
        if res is None:
            print("  [skip] %s (read failed)" % t)
            continue
        token, username = res
        vid, vname = verify_token(token)
        ok = vid == uid
        print("  %s -> %s (verify: %s)" % (uid, vname or username, "OK" if ok else "FAIL"))
        accounts.append({
            "user_id": uid,
            "username": vname or username,
            "token": token,
            "verified": ok,
        })
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"accounts": accounts}, f, indent=2, ensure_ascii=False)
        print("Exported %d account(s) to %s" % (len(accounts), args.output))

def cmd_login(args):
    token = args.token
    if not token:
        print("Provide --token", file=sys.stderr)
        sys.exit(1)
    vid, vname = verify_token(token)
    if vid:
        print("Login OK - user_id=%s username=%s" % (vid, vname))
    else:
        print("Login failed:", vname)

def main():
    ap = argparse.ArgumentParser(description="Discord token tool (sunbird format)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("retrieve", help="Retrieve tokens from Credential Manager")
    r.add_argument("-o", "--output", default="accounts.json", help="Output JSON file")
    l = sub.add_parser("login", help="Verify a token (login)")
    l.add_argument("--token", required=True, help="Discord token to verify")
    args = ap.parse_args()
    if args.cmd == "retrieve":
        cmd_retrieve(args)
    elif args.cmd == "login":
        cmd_login(args)

if __name__ == "__main__":
    main()
