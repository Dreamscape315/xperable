#!/usr/bin/env python3
"""pe_scan.py - fast static-anchor scan for Sony LinuxLoader PE images.

Usage: python pe_scan.py <LinuxLoader.pe> [more.pe ...]

Prints:
  * PE sections
  * fastboot command table entries (prefix -> handler) recovered from
    {prefix_ptr, handler_ptr} pairs in .data
  * the download handler's size-parser helper call and continuation RVA
    (the first-phase "stage1_cont" patch site)
  * fastboot RX/TX buffer allocation sizes used by the fastboot main loop
    (the 0x100000 / 0x1000000 constants passed to the transport alloc method)
  * RPMB state commit helper sites (mov w2, #0x998 ... mov w0, #1 ... bl)

This is a reconnaissance helper, not a port generator.  It only prints what it
can find heuristically; verify addresses in a disassembler before patching.
"""
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ll_analyze import PEImage, target_of_bl, adrp_target


CMD_STRINGS = [
    b"download:", b"flash:", b"erase:", b"getvar:", b"reboot",
    b"reboot-bootloader", b"reboot-fastboot", b"oem unlock",
]


def iter_ins(pe):
    start, size = pe.text[1], pe.text[2]
    return list(pe.disasm_range(start, start + size))


def image_qwords_containing(img, value, start=None, end=None):
    """Return offsets of 8-byte little-endian values equal to value."""
    pat = struct.pack("<Q", value)
    start = 0 if start is None else start
    end = len(img) if end is None else end
    out = []
    pos = start
    while True:
        i = img.find(pat, pos, end)
        if i < 0:
            break
        out.append(i)
        pos = i + 1
    return out


def scan_command_table(pe):
    img = bytes(pe.image)
    hits = {}
    for s in CMD_STRINGS:
        i = img.find(s)
        if i < 0:
            continue
        # avoid matching a longer string's prefix except for the canonical one
        end = img.find(b"\0", i)
        if end < 0:
            continue
        text = img[i:end]
        if text != s and s not in (b"reboot",):
            continue
        for at in image_qwords_containing(img, i):
            # entry looks like [prefix_ptr][handler_ptr] (16 bytes)
            if at + 16 > len(img):
                continue
            nxt = struct.unpack_from("<Q", img, at + 8)[0]
            if 0x1000 <= nxt < pe.text[1] + pe.text[2]:
                hits.setdefault(s.decode(), []).append((at, i, nxt))
    return hits


def find_buffer_sizes(ins, pe, cmd_ref):
    """Scan the function containing the 'Fastboot: Processing commands' ref."""
    # find prologue by walking back from cmd_ref
    start = None
    for x in ins:
        if x.address > cmd_ref:
            break
        if x.mnemonic == "sub" and x.op_str.startswith("sp, sp,"):
            start = x.address
    if start is None:
        return []
    out = []
    # pattern: mov w0, #imm ; ldr xN, [xM], #... ; ldr xN, [xN, #0x20] ; blr
    for i, x in enumerate(ins):
        if x.address < start or x.address > cmd_ref + 0x200:
            continue
        m = re.match(r"w0, #(0x[0-9a-f]+)$", x.op_str.strip())
        if not m:
            continue
        imm = int(m.group(1), 16)
        win = ins[i:i + 6]
        if any(y.mnemonic == "blr" for y in win) and any("ldr" in y.mnemonic and "#0x20]" in y.op_str for y in win):
            out.append((x.address, imm))
    return out


def find_download_helper(pe, ins, handler):
    """In download handler: find mov x0, x19 ; bl helper ; ... stage1_cont = ret."""
    for i, x in enumerate(ins):
        if x.address < handler or x.address > handler + 0x160:
            continue
        if x.mnemonic == "mov" and x.op_str.replace(" ", "") == "x0,x19":
            nxt = ins[i + 1] if i + 1 < len(ins) else None
            if nxt and nxt.mnemonic == "bl":
                return nxt.address, target_of_bl(nxt), nxt.address + 4
    return None


def find_commit_sites(ins):
    out = []
    for i, x in enumerate(ins):
        if x.mnemonic == "mov" and x.op_str.strip() == "w2, #0x998":
            win = ins[max(0, i - 8):i + 4]
            w0 = None
            bl = None
            for y in win:
                if y.mnemonic == "mov" and y.op_str.strip() == "w0, #1":
                    w0 = y.address
                if y.address > x.address and y.mnemonic == "bl" and bl is None:
                    bl = (y.address, target_of_bl(y))
            if w0 and bl:
                out.append((x.address, w0, bl[0], bl[1]))
    return out


def scan(path):
    pe = PEImage(path)
    img = bytes(pe.image)
    ins = iter_ins(pe)
    print("=" * 100)
    print("file:", path)
    print(f"size_of_image={pe.size_of_image:#x} entry={pe.entry:#x}")
    for name, va, vs, rp, rs in pe.sections:
        print(f"  {name:8s} rva={va:#08x} vsize={vs:#08x} raw={rp:#08x} rawsize={rs:#08x}")
    print("-- command table (prefix -> handler):")
    cmds = scan_command_table(pe)
    for k, v in cmds.items():
        seen = set()
        for at, prefix_rva, handler in v:
            if handler in seen:
                continue
            seen.add(handler)
            print(f"  {k:18s} entry@{at:#08x} handler={handler:#08x}")
    dl = cmds.get("download:", [])
    if dl:
        handler = dl[0][2]
        h = find_download_helper(pe, ins, handler)
        if h:
            print(f"-- download handler {handler:#08x}: helper={h[1]:#08x} at {h[0]:#08x}, stage1_cont={h[2]:#08x}")
        else:
            print(f"-- download handler {handler:#08x}: helper call pattern not found")
    for s in (b"Fastboot: Processing commands", b"Fastboot: Initializing...", b"Download Finished",
              b"Handling Cmd: %a", b"oem unlock", b"Device already unlocked"):
        i = img.find(s)
        if i < 0:
            continue
        print(f"-- string {s.decode()!r} @ {i:#08x}")
    cmd = img.find(b"Fastboot: Processing commands")
    if cmd >= 0:
        # find adrp+add x1 refs manually
        refs = []
        for i, x in enumerate(ins):
            if x.mnemonic == "adrp" and adrp_target(x) == (cmd & ~0xfff):
                if any(f"#0x{cmd & 0xfff:x}" in y.op_str and y.mnemonic == "add" for y in ins[i:i + 3]):
                    refs.append(x.address)
        for r in refs[:2]:
            sizes = find_buffer_sizes(ins, pe, r)
            print(f"-- fastboot buffer-size imm in function near {r:#08x}: " +
                  ", ".join(f"{a:#x}:#{v:#x}" for a, v in sizes))
    sites = find_commit_sites(ins)
    print("-- state commit helper candidates (mov w2,#0x998 / mov w0,#1 / bl):")
    seen = set()
    for w2, w0, bl, tgt in sites:
        key = (bl, tgt)
        if key in seen:
            continue
        seen.add(key)
        print(f"  mov w2 @ {w2:#08x}  mov w0 @ {w0:#08x}  bl @ {bl:#08x} -> {tgt:#08x}")
    return pe


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    for p in sys.argv[1:]:
        try:
            scan(p)
        except Exception as e:
            print(f"error: {p}: {e}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
