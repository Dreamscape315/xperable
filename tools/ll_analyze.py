#!/usr/bin/env python3
"""ll_analyze.py - small AArch64 LinuxLoader PE analysis helper for xperable ports.

Requires: pip install capstone
Usage: python ll_analyze.py <command> <LinuxLoader.pe> [args...]

Commands:
  info <pe>                     show image base, sections, size
  strings <pe> [substr]         list printable strings (default min len 4)
  xrefs <pe> <hexrva>           direct BL branches and ADRP+ADD references to RVA
  calls <pe> <start> <end>      list direct calls in a code range
  findstr <pe> <substring>      find strings and list ADRP+ADD code references
  disasm <pe> <start> <end>     disassemble a code range
  scanstruct <pe> <hexrva>      show loads/stores through a state struct pointer

Addresses are RVAs (offsets from the loaded LinuxLoader image base).
Example (q51):
  python ll_analyze.py findstr LinuxLoader-q51.pe "Download Finished"
  python ll_analyze.py scanstruct LinuxLoader-q51.pe 0xb4f50
"""
import struct
import sys

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except ImportError:
    print("error: capstone is required (pip install capstone)", file=sys.stderr)
    sys.exit(1)


class PEImage:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            raw = f.read()
        self.raw = raw
        e = struct.unpack_from("<I", raw, 0x3C)[0]
        self.pe_off = e
        nsec = struct.unpack_from("<H", raw, e + 6)[0]
        opt_size = struct.unpack_from("<H", raw, e + 20)[0]
        self.image_base = struct.unpack_from("<Q", raw, e + 24 + 24)[0]
        self.size_of_image = struct.unpack_from("<I", raw, e + 24 + 56)[0]
        self.entry = struct.unpack_from("<I", raw, e + 24 + 16)[0]
        sec_off = e + 24 + opt_size
        self.sections = []
        self.image = bytearray(self.size_of_image)
        hdr_len = min(len(raw), sec_off)
        self.image[:hdr_len] = raw[:hdr_len]
        for i in range(nsec):
            o = sec_off + i * 40
            name = raw[o:o + 8].rstrip(b"\0").decode(errors="replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", raw, o + 8)
            self.sections.append((name, vaddr, vsize, rawptr, rawsize))
            if rawsize and vaddr < self.size_of_image:
                n = min(rawsize, self.size_of_image - vaddr, len(raw) - rawptr)
                if n > 0:
                    self.image[vaddr:vaddr + n] = raw[rawptr:rawptr + n]
        self.text = next((s for s in self.sections if s[0] == ".text"), self.sections[0])
        self.cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def rva_to_off(self, rva):
        for name, vaddr, vsize, rawptr, rawsize in self.sections:
            if vaddr <= rva < vaddr + max(vsize, rawsize):
                return rawptr + (rva - vaddr)
        return rva if rva < len(self.raw) else None

    def disasm_range(self, start, end):
        code = bytes(self.image[start:end])
        return list(self.cs.disasm(code, start))

    def insn_at(self, rva):
        code = bytes(self.image[rva:rva + 4])
        if len(code) < 4:
            return None
        ins = list(self.cs.disasm(code, rva, 1))
        return ins[0] if ins else None


def parse_hex(s):
    return int(s, 16)


def target_of_bl(ins):
    if ins is None or ins.mnemonic not in ("bl", "b"):
        return None
    try:
        return int(ins.op_str.split("#")[1], 16)
    except (IndexError, ValueError):
        return None


def adrp_target(ins):
    if ins is None or ins.mnemonic != "adrp":
        return None
    try:
        return int(ins.op_str.split("#")[1], 16)
    except (IndexError, ValueError):
        return None


def find_refs(pe, target_rva):
    refs = []
    tstart, tsize = pe.text[1], pe.text[2]
    for ins in pe.disasm_range(tstart, tstart + tsize):
        t = target_of_bl(ins)
        if t == target_rva:
            refs.append((ins.address, "bl/b", ins.mnemonic, ins.op_str))
            continue
        if ins.mnemonic == "adrp":
            page = adrp_target(ins)
            if page is None or (page & ~0xFFF) != (target_rva & ~0xFFF):
                continue
            base_reg = ins.op_str.split(",")[0].strip()
            want = target_rva & 0xFFF
            # scan up to 5 following instructions for add/ldr/str using same base reg
            nxt = pe.insn_at(ins.address + 4)
            for k in range(1, 6):
                ni = pe.insn_at(ins.address + 4 * k)
                if ni is None:
                    break
                if ni.mnemonic in ("add", "ldr", "ldrb", "ldrh", "ldrsw", "str", "strb", "ldur", "stur"):
                    ops = [x.strip() for x in ni.op_str.split(",")]
                    if len(ops) >= 2 and ops[0] == base_reg or (len(ops) >= 2 and ops[1].startswith(base_reg)):
                        pass
                    if base_reg in ni.op_str:
                        # check immediate offset equals want
                        imm = None
                        if "#" in ni.op_str:
                            try:
                                imm = int(ni.op_str.split("#")[-1], 0)
                            except ValueError:
                                imm = None
                        if imm == want or (ni.mnemonic in ("add", "ldr", "ldrb", "str", "strb") and imm is not None and (page + imm) == target_rva):
                            refs.append((ins.address, "adrp+op", ni.mnemonic, ni.op_str))
                            break
                        if ni.mnemonic == "add" and imm is not None and (page + imm) == target_rva:
                            refs.append((ins.address, "adrp+add", ni.mnemonic, ni.op_str))
                            break
                    # if register clobbered as destination, stop
                    if ops[0] == base_reg and ni.mnemonic not in ("cmp", "tst"):
                        break
                if ni.mnemonic in ("b", "bl", "ret", "br"):
                    break
    return refs


def cmd_info(pe, args):
    print(f"file: {pe.path}")
    print(f"image_base: 0x{pe.image_base:x}  size_of_image: 0x{pe.size_of_image:x}  entry: 0x{pe.entry:x}")
    for name, vaddr, vsize, rawptr, rawsize in pe.sections:
        print(f"  {name:8s} rva=0x{vaddr:06x} vsize=0x{vsize:06x} raw=0x{rawptr:06x} rawsize=0x{rawsize:06x}")


def cmd_strings(pe, args):
    substr = args[0] if args else None
    minlen = 4
    data = bytes(pe.image)
    i = 0
    while i < len(data):
        if 0x20 <= data[i] < 0x7F:
            j = i
            while j < len(data) and 0x20 <= data[j] < 0x7F:
                j += 1
            if j - i >= minlen:
                s = data[i:j].decode("ascii", errors="replace")
                if substr is None or substr.lower() in s.lower():
                    print(f"  0x{i:06x}: {s[:120]}")
            i = j
        else:
            i += 1


def cmd_xrefs(pe, args):
    if not args:
        print("need target rva", file=sys.stderr)
        return
    target = parse_hex(args[0])
    for a, kind, mnem, op in find_refs(pe, target):
        print(f"  0x{a:06x}: {kind:8s} {mnem:6s} {op}")


def cmd_findstr(pe, args):
    if not args:
        print("need substring", file=sys.stderr)
        return
    substr = args[0]
    data = bytes(pe.image)
    hits = []
    i = 0
    while i < len(data):
        if 0x20 <= data[i] < 0x7F:
            j = i
            while j < len(data) and 0x20 <= data[j] < 0x7F:
                j += 1
            if j - i >= 4:
                s = data[i:j].decode("ascii", errors="replace")
                if substr.lower() in s.lower():
                    hits.append((i, s))
            i = j
        else:
            i += 1
    for rva, s in hits:
        print(f"string 0x{rva:06x}: {s[:120]}")
        for a, kind, mnem, op in find_refs(pe, rva):
            print(f"  ref 0x{a:06x}: {kind:8s} {mnem:6s} {op}")


def cmd_calls(pe, args):
    start, end = parse_hex(args[0]), parse_hex(args[1])
    for ins in pe.disasm_range(start, end):
        if ins.mnemonic in ("bl", "b"):
            t = target_of_bl(ins)
            if t is not None:
                print(f"  0x{ins.address:06x}: {ins.mnemonic:2s} 0x{t:06x}")


def cmd_disasm(pe, args):
    start, end = parse_hex(args[0]), parse_hex(args[1])
    for ins in pe.disasm_range(start, end):
        w = struct.unpack_from("<I", pe.image, ins.address)[0]
        print(f"{ins.address:06x}: {w:08x}  {ins.mnemonic:8s} {ins.op_str}")


def cmd_scanstruct(pe, args):
    """Heuristic: find ADRP xN, page; ADD xN, xN, #off (== struct) then list
    loads/stores using xN until it is overwritten."""
    struct_rva = parse_hex(args[0])
    tstart, tsize = pe.text[1], pe.text[2]
    insns = pe.disasm_range(tstart, tstart + tsize)
    seeds = []
    for idx, ins in enumerate(insns):
        if ins.mnemonic != "adrp":
            continue
        page = adrp_target(ins)
        if page is None or (page & ~0xFFF) != (struct_rva & ~0xFFF):
            continue
        reg = ins.op_str.split(",")[0].strip()
        for k in range(idx + 1, min(idx + 5, len(insns))):
            ni = insns[k]
            if ni.mnemonic == "add" and ni.op_str.startswith(reg + ", " + reg + ", #"):
                try:
                    imm = int(ni.op_str.split("#")[-1], 0)
                except ValueError:
                    continue
                if page + imm == struct_rva:
                    seeds.append((k + 1, reg))
                break
            if ni.mnemonic in ("str", "stp", "b", "bl"):
                break
    seen = {}
    for idx, reg in seeds:
        for j in range(idx, min(idx + 400, len(insns))):
            k = insns[j]
            if j > idx and k.mnemonic not in ("cmp", "tst", "cbz", "cbnz", "tbz", "tbnz") and k.op_str.startswith(reg + ","):
                break
            if k.mnemonic in ("b", "ret", "br"):
                break
            if k.mnemonic in ("ldr", "ldrb", "ldrh", "ldur", "str", "strb", "strh", "stur", "ldp", "stp"):
                if f"[{reg}" in k.op_str:
                    # extract displacement if present
                    disp = 0
                    if "#" in k.op_str:
                        try:
                            disp = int(k.op_str.rsplit("#", 1)[1].split("]")[0], 0)
                        except ValueError:
                            disp = 0
                    seen.setdefault(disp, []).append((k.address, k.mnemonic, k.op_str))
    for off in sorted(seen):
        print(f"=== +0x{off:02x} (0x{struct_rva + off:x})")
        for a, m, s in seen[off]:
            print(f"  {a:06x}: {m:6s} {s}")


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    cmd, path = sys.argv[1], sys.argv[2]
    args = sys.argv[3:]
    pe = PEImage(path)
    cmds = {
        "info": cmd_info, "strings": cmd_strings, "xrefs": cmd_xrefs,
        "calls": cmd_calls, "findstr": cmd_findstr, "disasm": cmd_disasm,
        "scanstruct": cmd_scanstruct,
    }
    if cmd not in cmds:
        print(__doc__)
        return 1
    if cmd in ("xrefs", "calls", "findstr", "disasm", "scanstruct") and not args:
        print(__doc__)
        return 1
    cmds[cmd](pe, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
