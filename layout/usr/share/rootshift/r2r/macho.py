"""Mach-O 解析：fat/thin、load commands、sections、chained fixups、导入表、stub 表。

不依赖任何第三方库；所有偏移都按「切片内偏移」处理，避免 fat 头带来的错位。
"""

import struct

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_CODE_SIGNATURE = 0x1D
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_UUID = 0x1B
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_IPHONEOS = 0x25

CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0

# dynamic loader info 里的 bind opcode
BIND_OPCODE_MASK = 0xF0
BIND_IMMEDIATE_MASK = 0x0F
BIND_OPCODE_DONE = 0x00
BIND_OPCODE_SET_DYLIB_ORDINAL_IMM = 0x10
BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB = 0x20
BIND_OPCODE_SET_DYLIB_SPECIAL_IMM = 0x30
BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM = 0x40
BIND_OPCODE_SET_TYPE_IMM = 0x50
BIND_OPCODE_SET_ADDEND_SLEB = 0x60
BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB = 0x70
BIND_OPCODE_ADD_ADDR_ULEB = 0x80
BIND_OPCODE_DO_BIND = 0x90
BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB = 0xA0
BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED = 0xB0
BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB = 0xC0
BIND_SYMBOL_FLAGS_WEAK_IMPORT = 0x1

CHAINED_PTR_ARM64E = 1
CHAINED_PTR_64 = 2
CHAINED_PTR_64_OFFSET = 6
CHAINED_PTR_ARM64E_USERLAND = 9
CHAINED_PTR_ARM64E_USERLAND24 = 12

CPU_ARCH_ABI64 = 0x01000000
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = CPU_TYPE_ARM | CPU_ARCH_ABI64


class MachOError(Exception):
    pass


def _uleb(buf, pos):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, pos


def _sleb(buf, pos):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                result -= (1 << shift)
            break
    return result, pos


def _cstr(buf, pos):
    end = buf.find(b"\x00", pos)
    if end < 0:
        end = len(buf)
    return buf[pos:end].decode("utf-8", "replace")


class Section(object):
    __slots__ = ("name", "segname", "addr", "size", "offset", "align", "flags")

    def __init__(self, name, segname, addr, size, offset, align, flags):
        self.name = name
        self.segname = segname
        self.addr = addr
        self.size = size
        self.offset = offset
        self.align = align
        self.flags = flags

    def __repr__(self):
        return "<%s,%s @%#x +%#x>" % (self.segname, self.name, self.addr, self.size)

    @property
    def end(self):
        return self.addr + self.size


class Segment(object):
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize", "maxprot", "initprot")

    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot):
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize
        self.maxprot = maxprot
        self.initprot = initprot

    def __repr__(self):
        return "<seg %s vm=%#x+%#x file=%#x+%#x>" % (
            self.name, self.vmaddr, self.vmsize, self.fileoff, self.filesize)


class Dylib(object):
    __slots__ = ("name", "cmd", "lc_offset")

    def __init__(self, name, cmd, lc_offset):
        self.name = name
        self.cmd = cmd
        self.lc_offset = lc_offset

    @property
    def is_weak(self):
        return self.cmd == LC_LOAD_WEAK_DYLIB

    def __repr__(self):
        return "<dylib %s%s>" % (self.name, " (weak)" if self.is_weak else "")


class Import(object):
    __slots__ = ("name", "lib_ordinal", "weak", "addend", "slot_off", "index")

    def __init__(self, name, lib_ordinal, weak, addend=0, index=-1):
        self.name = name
        self.lib_ordinal = lib_ordinal
        self.weak = weak
        self.addend = addend
        self.slot_off = None  # chained fixup 里该 import 的第一个绑定槽（切片内偏移）
        self.index = index

    def __repr__(self):
        return "<import %s ord=%d weak=%s>" % (self.name, self.lib_ordinal, self.weak)


class Slice(object):
    """一个 thin Mach-O（fat 的一个切片，或整个 thin 文件）。data 为切片 bytes。"""

    def __init__(self, data, cputype, cpusubtype):
        self.data = data
        self.cputype = cputype
        self.cpusubtype = cpusubtype
        self.segments = []
        self.sections = []
        self.dylibs = []
        self.imports = []
        self.bind_slots = []      # [(slot_off, import_index)]
        self.chains = []          # [(ptr_off, kind, key, value)]  kind: rebase/bind
        self.rebases = []         # [(ptr_off, target_off)]
        self.sig = None           # (dataoff, datasize)
        self.chained = None       # dict
        self._parse()

    # ---------- 地址换算 ----------
    def va2off(self, va):
        for s in self.segments:
            if s.vmaddr <= va < s.vmaddr + s.vmsize:
                off = va - s.vmaddr + s.fileoff
                if 0 <= off < len(self.data):
                    return off
        raise MachOError("va %#x 不在任何段内" % va)

    def off2va(self, off):
        for s in self.segments:
            if s.fileoff <= off < s.fileoff + s.filesize:
                return off - s.fileoff + s.vmaddr
        raise MachOError("off %#x 不在任何段内" % off)

    def try_off2va(self, off):
        try:
            return self.off2va(off)
        except MachOError:
            return None

    def section(self, segname, sectname=None):
        for s in self.sections:
            if s.segname == segname and (sectname is None or s.name == sectname):
                return s
        return None

    def sections_of(self, segname):
        return [s for s in self.sections if s.segname == segname]

    @property
    def is_arm64e(self):
        return (self.cpusubtype & 0xFF) == 2

    @property
    def arch_name(self):
        return "arm64e" if self.is_arm64e else "arm64"

    @property
    def base_va(self):
        return self.segments[0].vmaddr if self.segments else 0

    # ---------- 解析 ----------
    def _parse(self):
        d = self.data
        if len(d) < 32:
            raise MachOError("文件太短")
        magic = struct.unpack("<I", d[:4])[0]
        if magic != MH_MAGIC_64:
            raise MachOError("不是 64 位 Mach-O（magic=%#x）" % magic)
        self.header = struct.unpack("<IIIIIII", d[4:32])
        (self.cputype, self.cpusubtype, self.filetype, self.ncmds,
         self.sizeofcmds, self.flags, _res) = self.header

        off = 32
        for _ in range(self.ncmds):
            if off + 8 > len(d):
                raise MachOError("load command 越界")
            cmd, cmdsize = struct.unpack("<II", d[off:off + 8])
            if cmdsize < 8 or off + cmdsize > len(d):
                raise MachOError("load command 尺寸非法 @%#x" % off)
            base = cmd & 0x7FFFFFFF
            if base == 0x19:  # LC_SEGMENT_64
                self._parse_segment(off)
            elif base == 0xC or base == 0xD or base == 0x18 or base == 0x1F or base == 0x23:
                name_off = struct.unpack("<I", d[off + 8:off + 12])[0]
                self.dylibs.append(Dylib(_cstr(d, off + name_off), cmd, off))
            elif base == LC_CODE_SIGNATURE:
                self.sig = struct.unpack("<II", d[off + 8:off + 16])
            elif base == 0x34:  # LC_DYLD_CHAINED_FIXUPS
                self.chained = struct.unpack("<II", d[off + 8:off + 16])
            elif base in (LC_DYLD_INFO, 0x22):
                self.dyld_info = struct.unpack("<10I", d[off + 8:off + 48])
            off += cmdsize

        if self.chained:
            self._parse_chained_fixups()

    def _parse_segment(self, off):
        d = self.data
        segname = _cstr(d, off + 8)
        vmaddr, vmsize, fileoff, filesize = struct.unpack("<QQQQ", d[off + 24:off + 56])
        maxprot, initprot, nsects, _flags = struct.unpack("<4I", d[off + 56:off + 72])
        self.segments.append(Segment(segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot))
        p = off + 72
        for _ in range(nsects):
            sectname = _cstr(d, p)
            sg = _cstr(d, p + 16)
            addr, size = struct.unpack("<QQ", d[p + 32:p + 48])
            offset, align, reloff, nreloc, flags = struct.unpack("<5I", d[p + 48:p + 68])
            self.sections.append(Section(sectname, sg, addr, size, offset, align, flags))
            p += 80

    def _parse_chained_fixups(self):
        d = self.data
        dataoff, datasize = self.chained
        base = dataoff
        if base + 28 > len(d):
            return
        (ver, starts_off, imports_off, symbols_off, imports_count,
         imports_format, symbols_format) = struct.unpack("<7I", d[base:base + 28])
        self.imports = []
        for i in range(imports_count):
            eo = base + imports_off + i * 4
            if eo + 4 > len(d):
                break
            raw = struct.unpack("<I", d[eo:eo + 4])[0]
            ordinal = raw & 0xFF
            weak = (raw >> 8) & 1
            name_off = raw >> 9
            addend = 0
            if imports_format == 3:  # IMPORT_ADDEND
                ao = base + imports_off + imports_count * 4 + i * 4
                addend = struct.unpack("<i", d[ao:ao + 4])[0]
            name = _cstr(d, base + symbols_off + name_off)
            self.imports.append(Import(name, ordinal, bool(weak), addend, i))

        # 遍历 starts，把所有指针链走一遍
        # dyld_chained_starts_in_image: seg_count + seg_info_offset[seg_count]（相对本结构起点）
        starts = base + starts_off
        seg_count = struct.unpack("<I", d[starts:starts + 4])[0]
        for si in range(seg_count):
            eo = starts + 4 + si * 4
            if eo + 4 > len(d):
                break
            seg_info_off = struct.unpack("<I", d[eo:eo + 4])[0]
            if seg_info_off == 0:
                continue
            p = starts + seg_info_off
            if p + 22 > len(d):
                continue
            seg_size, page_size_raw, ptr_format, seg_offset, max_valid, page_count = \
                struct.unpack("<IHHQIH", d[p:p + 22])
            page_size = page_size_raw if page_size_raw else 0x1000
            seg_base = self.base_va + seg_offset
            for pi in range(page_count):
                q = p + 22 + pi * 2
                if q + 2 > len(d):
                    break
                ps = struct.unpack("<H", d[q:q + 2])[0]
                if ps == 0xFFFF:
                    continue
                ptr_va = seg_base + pi * page_size + ps
                self._walk_chain(ptr_va, ptr_format)

    def _walk_chain(self, ptr_va, ptr_format):
        d = self.data
        guard = 0
        while guard < 100000:
            guard += 1
            try:
                off = self.va2off(ptr_va)
            except MachOError:
                return
            if off + 8 > len(d):
                return
            v = struct.unpack("<Q", d[off:off + 8])[0]
            nxt = 0
            stride = 4
            if ptr_format in (CHAINED_PTR_64, CHAINED_PTR_64_OFFSET):
                is_bind = (v >> 63) & 1
                nxt = (v >> 51) & 0xFFF
                stride = 4
                if is_bind:
                    ordinal = v & 0xFFFFFF
                    addend = (v >> 24) & 0xFF
                    self.chains.append((off, "bind", ordinal, addend))
                    if ordinal:
                        self.bind_slots.append((off, ordinal - 1))
                else:
                    target = v & 0xFFFFFFFFF
                    toff = self._chain_target_off(target, ptr_format)
                    if toff is not None:
                        self.rebases.append((off, toff))
                    self.chains.append((off, "rebase", toff, 0))
            elif ptr_format in (CHAINED_PTR_ARM64E, CHAINED_PTR_ARM64E_USERLAND,
                                CHAINED_PTR_ARM64E_USERLAND24):
                is_bind = (v >> 62) & 1
                auth = (v >> 63) & 1
                nxt = (v >> 51) & 0x7FF
                stride = 8
                if is_bind:
                    ordinal = (v & 0xFFFFFF) if ptr_format == CHAINED_PTR_ARM64E_USERLAND24 \
                        else (v & 0xFFFF)
                    addend = (v >> 32) & 0x7FFFF
                    self.chains.append((off, "bind", ordinal, addend))
                    if ordinal:
                        self.bind_slots.append((off, ordinal - 1))
                elif auth:
                    target = v & 0xFFFFFFFF
                    toff = self._chain_target_off(target, ptr_format)
                    if toff is not None:
                        self.rebases.append((off, toff))
                    self.chains.append((off, "rebase", toff, 1))
                else:
                    target = v & 0x7FFFFFFFFFF
                    toff = self._chain_target_off(target, ptr_format)
                    if toff is not None:
                        self.rebases.append((off, toff))
                    self.chains.append((off, "rebase", toff, 0))
            else:
                return
            if nxt == 0:
                return
            ptr_va += nxt * stride

    def _chain_target_off(self, target, ptr_format):
        """chained rebase 的目标是 vmoffset（相对 image base），转成文件偏移。"""
        if ptr_format in (CHAINED_PTR_64,):
            # 老格式是绝对 vmaddr
            try:
                return self.va2off(target)
            except MachOError:
                return None
        try:
            return self.va2off(self.base_va + target)
        except MachOError:
            return None

    # ---------- 查询 ----------
    def find_import(self, name):
        """按名字找导入符号，支持 Mach-O 的下划线前缀差异。"""
        cands = {name, name.lstrip("_"), "_" + name.lstrip("_")}
        for imp in self.imports:
            if imp.name in cands:
                return imp
        return None

    def import_slots(self, index):
        return [off for off, idx in self.bind_slots if idx == index]

    def stubs(self):
        """返回 [(stub_va, target_va)]，覆盖 __stubs 与 __auth_stubs。"""
        out = []
        for sec in self.sections:
            if sec.name not in ("__stubs", "__auth_stubs", "__stub_helper"):
                continue
            step = 12 if sec.name == "__stubs" else 16
            n = sec.size // step if step else 0
            for i in range(n):
                va = sec.addr + i * step
                try:
                    off = self.va2off(va)
                except MachOError:
                    continue
                ins0 = struct.unpack("<I", self.data[off:off + 4])[0]
                if not _is_adrp(ins0):
                    continue
                _, page = _adrp(ins0, va)
                target = None
                # 第二条：add（arm64e auth stub）或 ldr（普通 stub）
                if off + 8 <= len(self.data):
                    ins1 = struct.unpack("<I", self.data[off + 4:off + 8])[0]
                    if (ins1 & 0xFF000000) == 0x91000000:  # add xN, xN, #imm
                        shift = (ins1 >> 22) & 3
                        imm = ((ins1 >> 10) & 0xFFF) << (12 * shift)
                        target = page + imm
                    elif (ins1 & 0xFFC00000) == 0xF9400000:  # ldr xN,[xN,#imm]
                        imm = ((ins1 >> 10) & 0xFFF) * 8
                        target = page + imm
                # 兜底：adrp 页 + 后续 4 条指令里的 ldr/add 立即数
                if target is None:
                    for k in (1, 2):
                        if off + 4 * k + 4 <= len(self.data):
                            ins = struct.unpack("<I", self.data[off + 4 * k:off + 8 + 4 * k])[0]
                            if (ins & 0xFFC00000) == 0xF9400000:
                                target = page + ((ins >> 10) & 0xFFF) * 8
                                break
                            if (ins & 0xFF000000) == 0x91000000:
                                target = page + ((ins >> 10) & 0xFFF)
                                break
                if target is not None:
                    out.append((va, target))
        return out

    def stub_slot_map(self):
        """GOT 槽偏移 -> [stub va]"""
        m = {}
        for sva, tva in self.stubs():
            try:
                soff = self.va2off(tva)
            except MachOError:
                continue
            m.setdefault(soff, []).append(sva)
        return m

    def codesign(self):
        if not self.sig:
            return None
        dataoff, datasize = self.sig
        d = self.data
        base = dataoff
        magic, length, count = struct.unpack(">III", d[base:base + 12])
        if magic != CSMAGIC_EMBEDDED_SIGNATURE:
            return None
        entries = []
        for k in range(count):
            t, o = struct.unpack(">II", d[base + 12 + k * 8:base + 20 + k * 8])
            blob = base + o
            bm, bl = struct.unpack(">II", d[blob:blob + 8])
            entries.append({"type": t, "off": blob, "magic": bm, "len": bl})
        return {"base": base, "len": length, "entries": entries}


def _is_adrp(ins):
    return (ins & 0x9F000000) == 0x90000000


def _adrp(ins, pc):
    rd = ins & 0x1F
    immlo = (ins >> 29) & 3
    immhi = (ins >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    return rd, (pc & ~0xFFF) + (imm << 12)


class FatBinary(object):
    def __init__(self, data):
        self.data = data
        self.is_fat = False
        self.slices = []
        magic = struct.unpack(">I", data[:4])[0]
        if magic in (FAT_MAGIC, FAT_MAGIC_64):
            self.is_fat = True
            n = struct.unpack(">I", data[4:8])[0]
            wide = magic == FAT_MAGIC_64
            ent = 32 if wide else 20
            for i in range(n):
                p = 8 + i * ent
                cpu, sub = struct.unpack(">II", data[p:p + 8])
                if wide:
                    off, size = struct.unpack(">QQ", data[p + 8:p + 24])
                else:
                    off, size = struct.unpack(">II", data[p + 8:p + 16])
                self.slices.append(Slice(data[off:off + size], cpu, sub))
        else:
            m = struct.unpack("<I", data[:4])[0]
            if m != MH_MAGIC_64:
                raise MachOError("未知文件格式")
            cpu, sub = struct.unpack("<II", data[4:12])
            self.slices.append(Slice(data, cpu, sub))

    @property
    def archs(self):
        return [s.arch_name for s in self.slices]

    def rebuild(self):
        """按切片把改动的数据写回（保持原有 fat 头布局）。"""
        if not self.is_fat:
            return self.slices[0].data
        out = bytearray(self.data)
        magic = struct.unpack(">I", out[:4])[0]
        wide = magic == FAT_MAGIC_64
        n = struct.unpack(">I", out[4:8])[0]
        ent = 32 if wide else 20
        for i in range(n):
            p = 8 + i * ent
            if wide:
                off, size = struct.unpack(">QQ", out[p + 8:p + 24])
            else:
                off, size = struct.unpack(">II", out[p + 8:p + 16])
            new = self.slices[i].data
            if len(new) > size:
                raise MachOError("切片 %d 变大，不支持" % i)
            out[off:off + len(new)] = new
            # 剩余部分保持原样（通常切片已按对齐填充）
        return bytes(out)
