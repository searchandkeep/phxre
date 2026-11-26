import argparse, mmap, os, struct, sys
import numpy as np
import capstone

IMAGEBASE = 0x140000000
TEXT_RAWPTR = 0x600
TEXT_VA_BASE = 0x1000

TARGETS = {
    0x157e4e6e0: "CryptProtectData_IAT",
    0x157e4e6f0: "CryptUnprotectData_IAT",
    0x157e4e3c8: "CredReadW_IAT",
    0x157e4e3d0: "CredWriteW_IAT",
    0x157e4e3b8: "CredDeleteW_IAT",
    0x157e4e3c0: "CredFree_IAT",
    0x157e4e3d8: "CryptAcquireContextW_IAT",
    0x157e4e3e0: "CryptGenRandom_IAT",
    0x157e4e3e8: "CryptReleaseContext_IAT",
    0x157e4d2d8: "GetProcAddress_IAT",
    0x167edda0: "StoredTokens_struct",
}

def find_binary():
    candidates = [
        os.path.expandvars(r"%LOCALAPPDATA%\DiscordPhoenix\app\Discord.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Discord\app\Discord.exe"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None

def parse_args():
    ap = argparse.ArgumentParser(description="Cross-reference scan of Discord.exe .text")
    ap.add_argument("binary", nargs="?", default=None)
    ap.add_argument("-o", "--output", default="xref5.txt")
    return ap.parse_args()

def fileoff_to_va(fo):
    return IMAGEBASE + TEXT_VA_BASE + (fo - TEXT_RAWPTR)

def main():
    args = parse_args()
    binary = args.binary or find_binary()
    if not binary or not os.path.isfile(binary):
        print("Binary not found. Pass path as argument.", file=sys.stderr)
        sys.exit(1)
    size = os.path.getsize(binary)
    TEXT_END = TEXT_RAWPTR + 0x132c7400
    all_hits = []
    with open(binary, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        off = TEXT_RAWPTR
        while off < TEXT_END:
            end = min(TEXT_END, off + 64 * 1024 * 1024)
            view = mm[off:end]
            arr = np.frombuffer(view, dtype=np.uint8)
            n = len(arr)
            abs_off = off

            cand = np.where(arr == 0xFF)[0]
            cand = cand[cand + 6 <= n]
            b1 = arr[cand + 1]
            m = b1 == 0x15
            cand = cand[m]
            if len(cand) > 0:
                idx = cand + 2
                bb = arr[idx[:, None] + np.arange(4)]
                disp = (bb[:, 0].astype(np.int32) |
                        (bb[:, 1].astype(np.int32) << 8) |
                        (bb[:, 2].astype(np.int32) << 16) |
                        (bb[:, 3].astype(np.int32) << 24))
                instr_va = IMAGEBASE + TEXT_VA_BASE + (abs_off + cand - TEXT_RAWPTR)
                tgt_va = instr_va.astype(np.int64) + 6 + disp.astype(np.int64)
                m2 = np.isin(tgt_va, list(TARGETS))
                for p, t in zip((abs_off + cand[m2]).tolist(), tgt_va[m2].tolist()):
                    all_hits.append((p, t, "call_indirect"))

            cand2 = np.where(arr == 0x48)[0]
            cand2 = cand2[cand2 + 7 <= n]
            b1b = arr[cand2 + 1]
            b2b = arr[cand2 + 2]
            modrm_ok = np.isin(b2b, [0x05, 0x0d, 0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d])
            mB = ((b1b == 0x8d) | (b1b == 0x8b)) & modrm_ok
            cand2 = cand2[mB]
            if len(cand2) > 0:
                idx = cand2 + 3
                bb = arr[idx[:, None] + np.arange(4)]
                disp = (bb[:, 0].astype(np.int32) |
                        (bb[:, 1].astype(np.int32) << 8) |
                        (bb[:, 2].astype(np.int32) << 16) |
                        (bb[:, 3].astype(np.int32) << 24))
                instr_va = IMAGEBASE + TEXT_VA_BASE + (abs_off + cand2 - TEXT_RAWPTR)
                tgt_va = instr_va.astype(np.int64) + 7 + disp.astype(np.int64)
                m2 = np.isin(tgt_va, list(TARGETS))
                for p, t in zip((abs_off + cand2[m2]).tolist(), tgt_va[m2].tolist()):
                    all_hits.append((p, t, "lea_mov"))
            off += 64 * 1024 * 1024
    finally:
        mm.close()

    by_target = {}
    for pos_off, tgt, kind in all_hits:
        by_target.setdefault(tgt, []).append((pos_off, kind))

    lines = []
    lines.append("xref5.py - .text cross-reference scan (auto-detect)")
    lines.append("binary: %s (size=%d)" % (binary, size))
    lines.append("total refs found: %d" % len(all_hits))
    lines.append("")
    for tgt in sorted(TARGETS):
        hits = by_target.get(tgt, [])
        lines.append("=== %s (target 0x%x) : %d ref(s) ===" % (TARGETS[tgt], tgt, len(hits)))
        for pos_off, kind in hits:
            lines.append("  fileoff=0x%x  VA=0x%x  [%s]" % (pos_off, fileoff_to_va(pos_off), kind))
        lines.append("")

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with open(binary, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    try:
        for tgt in sorted(TARGETS):
            for pos_off, kind in by_target.get(tgt, []):
                va = fileoff_to_va(pos_off)
                start_fo = max(TEXT_RAWPTR, pos_off - 64)
                end_fo = min(TEXT_END, pos_off + 128)
                code = mm[start_fo:end_fo]
                lines.append("--- ref to %s at fileoff 0x%x VA 0x%x [%s] ---" % (TARGETS[tgt], pos_off, va, kind))
                for ins in md.disasm(code, fileoff_to_va(start_fo)):
                    marker = "  <<<" if ins.address == va else ""
                    lines.append("  0x%x: %s %s%s" % (ins.address, ins.mnemonic, ins.op_str, marker))
                lines.append("")
    finally:
        mm.close()

    with open(args.output, "w", encoding="utf-8") as g:
        g.write("\n".join(lines))
    print("done - %d refs found, output: %s" % (len(all_hits), args.output))

if __name__ == "__main__":
    main()
