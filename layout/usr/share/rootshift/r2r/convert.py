"""转换主流程：roothide(隐根) deb -> rootless(无根) deb。

处理顺序：
  1. 解包 deb、枚举 Mach-O
  2. 探测依赖链（libroothide / libhide2less / .jbroot 路径）
  3. 弱链接改造（不删 load command，避免库序号错位）
  4. 导入符号弱引用
  5. jbroot 调用桩直通
  6. jbroot 调用点的路径分类与改写
  7. 双层页哈希重签
  8. control 字段修正 + 数据树加 var/jb 前缀 + 重新打包
"""

import os
import re
import shutil
import struct
import tempfile

from . import arm64
from . import deb
from . import macho
from . import sign as csign

ROOTHIDE_LIB_HINTS = ("libroothide", "libhide2less", "libroothidehook", "roothide")
ROOTLESS_ROOT = "/var/jb"

# 这些前缀属于越狱根内的系统路径，rootless 下需要加 /var/jb
JBROOT_SYSTEM_PREFIXES = (
    "/Library/", "/usr/", "/Applications/", "/System/Library/",
    "/bin/", "/sbin/", "/etc/", "/private/preboot/", "/var/stash/",
    "/opt/", "/cores/", "/Developer/",
)
# 这些是真实设备路径，rootless 下原样保留
DEVICE_PREFIXES = (
    "/var/mobile/", "/private/var/mobile/", "/var/containers/",
    "/private/var/containers/", "/var/root/", "/private/var/root/",
    "/tmp/", "/private/tmp/", "/var/tmp/", "/dev/", "/private/etc/",
)

CF_FLAGS_UNICODE = 0x10


class Finding(object):
    def __init__(self, level, scope, msg):
        self.level = level
        self.scope = scope
        self.msg = msg

    def __str__(self):
        return "[%s] %s: %s" % (self.level, self.scope, self.msg)


class Report(object):
    def __init__(self):
        self.findings = []
        self.files = []          # [(path, arch, detail)]
        self.patches = []        # [(file, arch, addr, what)]
        self.paths = []          # [(file, arch, orig, kind, action, new)]

    def add(self, level, scope, msg):
        self.findings.append(Finding(level, scope, msg))

    def warn(self, scope, msg):
        self.add("WARN", scope, msg)

    def info(self, scope, msg):
        self.add("INFO", scope, msg)

    def error(self, scope, msg):
        self.add("ERROR", scope, msg)

    @property
    def has_error(self):
        return any(f.level == "ERROR" for f in self.findings)

    def text(self):
        out = []
        for f in self.findings:
            out.append(str(f))
        return "\n".join(out)


def is_macho(path):
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return False
    if len(head) < 4:
        return False
    be = struct.unpack(">I", head[:4])[0]
    if be in (macho.FAT_MAGIC, macho.FAT_MAGIC_64):
        return True
    le = struct.unpack("<I", head[:4])[0]
    return le == macho.MH_MAGIC_64


def iter_macho(root):
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            p = os.path.join(dirpath, name)
            if os.path.islink(p):
                continue
            if is_macho(p):
                yield p


def is_roothide_lib(name):
    low = name.lower()
    return any(h in low for h in ROOTHIDE_LIB_HINTS)


def classify_path(path, tree_root):
    """返回 ('keep'|'prefix'|'unknown')"""
    p = path.strip()
    if not p.startswith("/"):
        return "unknown"
    if p.startswith(ROOTLESS_ROOT + "/") or p == ROOTLESS_ROOT:
        return "keep"
    for pre in DEVICE_PREFIXES:
        if p.startswith(pre):
            return "keep"
    # 包里确有这个文件 -> 一定是包内资源
    cand = os.path.join(tree_root, "var", "jb", p.lstrip("/"))
    if os.path.exists(cand):
        return "prefix"
    for pre in JBROOT_SYSTEM_PREFIXES:
        if p.startswith(pre):
            return "prefix"
    return "unknown"


class SpaceAllocator(object):
    """在 __TEXT 段里找未被任何 section 占用的零字节空洞，用于放新字符串。"""

    def __init__(self, sl):
        self.sl = sl
        self.free = []
        text = None
        for seg in sl.segments:
            if seg.name == "__TEXT":
                text = seg
                break
        if text is None:
            return
        seg_start = text.fileoff
        seg_end = min(text.fileoff + text.filesize, len(sl.data))
        used = []
        for sec in sl.sections:
            if sec.segname != "__TEXT":
                continue
            if sec.offset == 0 and sec.size == 0:
                continue
            s = max(sec.offset, seg_start)
            e = min(sec.offset + sec.size, seg_end)
            if e > s:
                used.append((s, e))
        used.sort()
        cur = seg_start
        for s, e in used:
            if s > cur:
                self.free.append((cur, s))
            cur = max(cur, e)
        if cur < seg_end:
            self.free.append((cur, seg_end))

    def alloc(self, need, align=8):
        data = self.sl.data
        for i, (s, e) in enumerate(self.free):
            start = (s + align - 1) & ~(align - 1)
            j = start
            while j + need <= e:
                if not any(data[j:j + need]):
                    self.free[i] = (j + need, e)
                    return j
                j += align
        return None


class Ctx(object):
    def __init__(self, report, tree_root, opts):
        self.report = report
        self.tree_root = tree_root
        self.opts = opts


def chained_target(sl, entry_off):
    """从 chained fixup 的指针值里取 rebase 目标（返回切片内文件偏移）。"""
    v = struct.unpack("<Q", sl.data[entry_off:entry_off + 8])[0]
    if sl.chained is None:
        return None
    fmt = _slice_ptr_format(sl)
    if fmt in (macho.CHAINED_PTR_64, macho.CHAINED_PTR_64_OFFSET):
        if (v >> 63) & 1:
            return None
        tgt = v & 0xFFFFFFFFF
        if fmt == macho.CHAINED_PTR_64:
            try:
                return sl.va2off(tgt)
            except macho.MachOError:
                return None
    elif fmt in (macho.CHAINED_PTR_ARM64E, macho.CHAINED_PTR_ARM64E_USERLAND,
                 macho.CHAINED_PTR_ARM64E_USERLAND24):
        if (v >> 62) & 1:
            return None
        auth = (v >> 63) & 1
        tgt = (v & 0xFFFFFFFF) if auth else (v & 0x7FFFFFFFFFF)
    else:
        return None
    try:
        return sl.va2off(sl.base_va + tgt)
    except macho.MachOError:
        return None


def set_chained_target(sl, entry_off, new_off):
    """把 chained fixup 指针指向同镜像内的新位置（保留 next/auth 等高位）。"""
    v = struct.unpack("<Q", sl.data[entry_off:entry_off + 8])[0]
    fmt = _slice_ptr_format(sl)
    vmoff = sl.off2va(new_off) - sl.base_va
    if fmt in (macho.CHAINED_PTR_64, macho.CHAINED_PTR_64_OFFSET):
        if fmt == macho.CHAINED_PTR_64:
            tgt = sl.off2va(new_off)
        else:
            tgt = vmoff
        v = (v & ~0xFFFFFFFFF) | (tgt & 0xFFFFFFFFF)
    else:
        if (v >> 63) & 1:  # auth rebase
            v = (v & ~0xFFFFFFFF) | (vmoff & 0xFFFFFFFF)
        else:
            v = (v & ~0x7FFFFFFFFFF) | (vmoff & 0x7FFFFFFFFFF)
    sl.data[entry_off:entry_off + 8] = struct.pack("<Q", v)


def _slice_ptr_format(sl):
    if not sl.chained:
        return None
    d = sl.data
    base = sl.chained[0]
    try:
        starts_off = struct.unpack("<I", d[base + 4:base + 8])[0]
        starts = base + starts_off
        seg_count = struct.unpack("<I", d[starts:starts + 4])[0]
        for si in range(seg_count):
            seg_info_off = struct.unpack("<I", d[starts + 4 + si * 4:starts + 8 + si * 4])[0]
            if seg_info_off == 0:
                continue
            p = starts + seg_info_off
            return struct.unpack("<H", d[p + 6:p + 8])[0]
    except struct.error:
        pass
    return None


def read_cstring(sl, off, limit=1024):
    if off is None or off < 0 or off >= len(sl.data):
        return None
    end = sl.data.find(b"\x00", off, min(off + limit, len(sl.data)))
    if end < 0:
        return None
    raw = sl.data[off:end]
    if not raw:
        return None
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not all(32 <= ord(c) < 127 for c in s):
        return None
    return s


def read_cfstring(sl, off):
    """判断 off 处是否为 CFString 结构，返回 (data_off, length, is_unicode) 或 None。"""
    if off is None or off < 0 or off + 32 > len(sl.data):
        return None
    flags = struct.unpack("<Q", sl.data[off + 8:off + 16])[0]
    length = struct.unpack("<Q", sl.data[off + 24:off + 32])[0]
    if length > 4096:
        return None
    known = (0x7C8, 0x7D0, 0x7D8, 0x7E0, 0x7F0, 0x7F8, 0x800)
    if (flags & 0xFFFFFFFF) not in known and (flags & 0xFFFF) not in known:
        return None
    data_off = chained_target(sl, off + 16)
    return (data_off, length, bool(flags & CF_FLAGS_UNICODE))


def trace_x0(sl, call_off):
    """从调用点往前模拟少量指令，推断 x0 的来源。"""
    regs = {}
    start_off = max(call_off - 4 * 24, 0)
    off = start_off
    while off < call_off:
        ins = struct.unpack("<I", sl.data[off:off + 4])[0]
        va = sl.off2va(off)
        if arm64.is_adrp(ins):
            rd, page = arm64.adrp_dec(ins, va)
            regs[rd] = ("page", page)
        elif arm64.is_add_imm(ins):
            rd, rn, imm = arm64.addsub_dec(ins)
            if rn in regs and regs[rn][0] == "page":
                regs[rd] = ("addr", regs[rn][1] + imm)
        elif arm64.is_ldr_uoff(ins):
            rt, rn, imm = arm64.ldr_uoff_dec(ins)
            if rn in regs and regs[rn][0] in ("addr", "page"):
                base = regs[rn][1]
                regs[rt] = ("mem", base + imm)
        elif arm64.is_ldr_literal(ins):
            rt, tgt = arm64.ldr_literal_dec(ins, va)
            regs[rt] = ("mem", tgt)
        off += 4
    return regs.get(0)


def resolve_string(sl, src):
    """把 trace 结果解析成 (kind, str_off, extra)。kind: cstr / cfstring"""
    if src is None:
        return None
    kind, addr = src
    if kind == "addr":
        try:
            off = sl.va2off(addr)
        except macho.MachOError:
            return None
        cf = read_cfstring(sl, off)
        if cf and cf[0] is not None:
            s = decode_cf(sl, cf)
            if s:
                return ("cfstring", cf[0], cf, s)
        s = read_cstring(sl, off)
        if s:
            return ("cstr", off, None, s)
        return None
    if kind == "mem":
        try:
            off = sl.va2off(addr)
        except macho.MachOError:
            return None
        tgt = chained_target(sl, off)
        if tgt is not None:
            s = read_cstring(sl, tgt)
            if s:
                return ("cstr", tgt, None, s)
        return None
    return None


def decode_cf(sl, cf):
    data_off, length, uni = cf
    if data_off is None:
        return None
    if uni:
        raw = sl.data[data_off:data_off + length * 2]
        try:
            return raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    raw = sl.data[data_off:data_off + length]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def find_jbroot_symbols(sl):
    """匹配 jbroot 导入符号：C 版 _jbroot、C++ 版 __Z6jbrootP8NSString / __Z6jbrootPKc。"""
    out = []
    for imp in sl.imports:
        n = imp.name
        bare = n.lstrip("_")
        if bare == "jbroot" or bare.startswith("jbroot") or "6jbroot" in n:
            out.append(imp)
    return out


def convert_macho(path, rel, ctx, dry=False):
    """处理单个 Mach-O 文件。返回 True 表示有改动。"""
    rep = ctx.report
    data = bytearray(open(path, "rb").read())
    try:
        fat = macho.FatBinary(bytes(data))
    except macho.MachOError as e:
        rep.warn(rel, "解析失败：%s" % e)
        return False

    changed = False
    for si, sl in enumerate(fat.slices):
        sl.data = bytearray(sl.data)
        arch = sl.arch_name
        rep.files.append((rel, arch, "slice %d · %s" % (si, csign.summary(sl))))

        # --- 1. 依赖链 ---
        for lib in sl.dylibs:
            nm = lib.name
            if is_roothide_lib(nm):
                if lib.cmd != macho.LC_LOAD_WEAK_DYLIB:
                    off = lib.lc_offset
                    sl.data[off:off + 4] = struct.pack("<I", macho.LC_LOAD_WEAK_DYLIB)
                    rep.patches.append((rel, arch, hex(off), "load command 强链接 -> 弱链接（%s）" % nm))
                    changed = True
            elif ".jbroot" in nm:
                newname = re.sub(r"^.*?\.jbroot", ROOTLESS_ROOT, nm)
                if not newname.startswith("/"):
                    newname = ROOTLESS_ROOT + "/" + newname.lstrip("/")
                name_off = struct.unpack("<I", sl.data[lib.lc_offset + 8:lib.lc_offset + 12])[0]
                start = lib.lc_offset + name_off
                max_len = lib.lc_offset + struct.unpack(
                    "<I", sl.data[lib.lc_offset + 4:lib.lc_offset + 8])[0] - start
                if len(newname) + 1 <= max_len:
                    sl.data[start:start + max_len] = b"\x00" * max_len
                    sl.data[start:start + len(newname)] = newname.encode()
                    rep.patches.append((rel, arch, hex(lib.lc_offset),
                                        "依赖路径 %s -> %s" % (nm, newname)))
                    changed = True
                else:
                    rep.warn(rel, "依赖路径过长放不下：%s -> %s" % (nm, newname))

        # --- 2. 路径改写 ---
        # 必须在改桩之前做：桩被换成 ret 之后，就反推不出它指向哪个 GOT 槽了
        changed |= rewrite_paths(sl, rel, arch, ctx, rep)

        # --- 3. jbroot 导入符号弱化 + 调用桩直通 ---
        imports = find_jbroot_symbols(sl)
        if imports:
            stub_map = sl.stub_slot_map()
            for imp in imports:
                if not imp.weak and sl.chained:
                    base = sl.chained[0]
                    imports_off = struct.unpack("<I", sl.data[base + 8:base + 12])[0]
                    eo = base + imports_off + imp.index * 4
                    raw = struct.unpack("<I", sl.data[eo:eo + 4])[0]
                    sl.data[eo:eo + 4] = struct.pack("<I", raw | (1 << 8))
                    rep.patches.append((rel, arch, hex(eo), "导入符号 %s 改为弱引用" % imp.name))
                    changed = True

                slots = sl.import_slots(imp.index)
                if not slots:
                    rep.warn(rel, "%s 没有找到绑定槽（可能被内联或 dlsym）" % imp.name)
                    continue
                stub_hit = 0
                for slot in slots:
                    for sva in stub_map.get(slot, []):
                        try:
                            soff = sl.va2off(sva)
                        except macho.MachOError:
                            continue
                        cur = struct.unpack("<I", sl.data[soff:soff + 4])[0]
                        if arm64.is_ret(cur):
                            continue
                        sl.data[soff:soff + 4] = struct.pack("<I", arm64.RET)
                        rep.patches.append((rel, arch, hex(soff),
                                            "调用桩直通（%s @%#x）" % (imp.name, sva)))
                        stub_hit += 1
                        changed = True
                if stub_hit == 0:
                    rep.info(rel, "%s 未发现需要改写的桩（可能已是直通）" % imp.name)

        # --- 4. 重签 ---
        if changed:
            try:
                stats = csign.resign(sl)
                if stats:
                    rep.info(rel, "%s 页哈希重算：%s" % (
                        arch, "、".join("%s %d 页" % (
                            {1: "SHA-1", 2: "SHA-256", 3: "SHA-384"}.get(s["hash_type"], s["hash_type"]),
                            s["pages"]) for s in stats)))
            except csign.SignError as e:
                rep.error(rel, "%s 重签失败：%s" % (arch, e))

    if changed and not dry:
        out = fat.rebuild()
        with open(path, "wb") as f:
            f.write(out)
    return changed


def rewrite_paths(sl, rel, arch, ctx, rep):
    """把 jbroot() 调用里需要加 /var/jb 的包内路径改写掉。"""
    changed = False
    imports = find_jbroot_symbols(sl)
    if not imports:
        return False
    stub_vas = set()
    stub_map = sl.stub_slot_map()
    for imp in imports:
        for slot in sl.import_slots(imp.index):
            for sva in stub_map.get(slot, []):
                stub_vas.add(sva)
    if not stub_vas:
        return False

    # 扫 __text 找 bl -> stub
    text = sl.section("__TEXT", "__text")
    if text is None:
        return False
    calls = []
    off = text.offset
    end = min(text.offset + text.size, len(sl.data))
    while off + 4 <= end:
        ins = struct.unpack("<I", sl.data[off:off + 4])[0]
        if arm64.is_bl(ins):
            va = sl.off2va(off)
            if arm64.bl_dec(ins, va) in stub_vas:
                calls.append(off)
        off += 4

    if not calls:
        rep.info(rel, "%s 未发现 jbroot 调用点" % arch)
        return False

    # 先按字符串分组：同一条串常被多处引用，空间只分配一次
    groups = {}
    for call_off in calls:
        src = trace_x0(sl, call_off)
        res = resolve_string(sl, src)
        if res is None:
            rep.warn(rel, "%s 调用点 @%#x 参数无法静态解析（需人工确认）" % (
                arch, sl.off2va(call_off)))
            continue
        kind, str_off, cf, s = res
        if not s.startswith("/"):
            continue
        cls = classify_path(s, ctx.tree_root)
        if cls == "keep":
            rep.paths.append((rel, arch, s, "保留（设备路径/已带前缀）"))
            continue
        if cls == "unknown":
            rep.warn(rel, "%s 路径分类不确定，按原样保留：%s" % (arch, s))
            rep.paths.append((rel, arch, s, "保留（分类不确定，需人工确认）"))
            continue
        g = groups.get(s)
        if g is None:
            g = {"res": res, "src": src, "calls": [], "done": False, "new": ROOTLESS_ROOT + s}
            groups[s] = g
        g["calls"].append(call_off)

    if not groups:
        return False

    alloc = SpaceAllocator(sl)
    for s, g in groups.items():
        kind, str_off, cf, _s = g["res"]
        new = g["new"]
        uni = bool(cf and cf[2])
        if kind == "cstr":
            raw = new.encode() + b"\x00"
        else:
            raw = (new.encode("utf-16-le") + b"\x00\x00") if uni else (new.encode() + b"\x00")
        target = alloc.alloc((len(raw) + 7) & ~7)
        if target is None:
            rep.error(rel, "%s 空间不足，写不下新路径：%s" % (arch, new))
            continue
        sl.data[target:target + len(raw)] = raw
        tva = sl.off2va(target)
        ok = 0
        if kind == "cstr":
            for call_off in g["calls"]:
                if fix_cstr_ref(sl, call_off, g["src"], tva):
                    ok += 1
                    rep.patches.append((rel, arch, hex(call_off), "路径 %s -> %s" % (s, new)))
        else:
            cf_off = find_cfstruct_for(sl, str_off)
            if cf_off is None:
                rep.warn(rel, "%s 找不到 CFString 结构，跳过：%s" % (arch, s))
                continue
            set_chained_target(sl, cf_off + 16, target)
            sl.data[cf_off + 24:cf_off + 32] = struct.pack("<Q", len(new))
            ok = len(g["calls"])
            rep.patches.append((rel, arch, hex(cf_off),
                                "CFString 路径 %s -> %s（长度 %d）" % (s, new, len(new))))
        if ok:
            rep.paths.append((rel, arch, s, "改写 -> " + new))
            changed = True
        else:
            rep.warn(rel, "%s 新路径写好了但引用点改不动：%s" % (arch, new))
    return changed


def fix_cstr_ref(sl, call_off, src, target_va):
    """把调用点对 C 字符串的引用指向新地址。两种形态：adrp+add 或 adrp+ldr(常量表)。"""
    if src is None:
        return False
    if src[0] == "addr":
        return point_to(sl, call_off, target_va)
    if src[0] == "mem":
        try:
            off = sl.va2off(src[1])
        except macho.MachOError:
            return False
        set_chained_target(sl, off, sl.va2off(target_va))
        return True
    return False


def find_cfstruct_for(sl, str_off):
    """在 __cfstring 段里找 data 指向 str_off 的结构。"""
    sec = sl.section("__DATA", "__cfstring") or sl.section("__DATA_CONST", "__cfstring")
    if sec is None:
        for s in sl.sections:
            if s.name == "__cfstring":
                sec = s
                break
    if sec is None:
        return None
    p = sec.offset
    end = min(sec.offset + sec.size, len(sl.data))
    while p + 32 <= end:
        tgt = chained_target(sl, p + 16)
        if tgt == str_off:
            return p
        p += 32
    return None


def point_to(sl, call_off, target_va):
    """把调用点前的 adrp/add 对改成指向 target_va。"""
    off = call_off - 4
    steps = 0
    while off >= 0 and steps < 16:
        ins = struct.unpack("<I", sl.data[off:off + 4])[0]
        if arm64.is_add_imm(ins):
            rd, rn, imm = arm64.addsub_dec(ins)
            if rd == 0 and rn == 0:
                prev = off - 4
                pins = struct.unpack("<I", sl.data[prev:prev + 4])[0]
                if arm64.is_adrp(pins):
                    va = sl.off2va(off)
                    pva = sl.off2va(prev)
                    new_adrp = arm64.adrp_enc(pins, pva, target_va)
                    new_add = arm64.add_imm_enc(ins, target_va & 0xFFF)
                    sl.data[prev:prev + 4] = struct.pack("<I", new_adrp)
                    sl.data[off:off + 4] = struct.pack("<I", new_add)
                    return True
        off -= 4
        steps += 1
    return False


def analyze_only(path, rel, ctx):
    """只读分析：不改任何字节。"""
    rep = ctx.report
    try:
        fat = macho.FatBinary(open(path, "rb").read())
    except macho.MachOError as e:
        rep.warn(rel, "解析失败：%s" % e)
        return
    for si, sl in enumerate(fat.slices):
        arch = sl.arch_name
        rep.files.append((rel, arch, "slice %d · %s" % (si, csign.summary(sl))))
        rh_libs = [d for d in sl.dylibs if is_roothide_lib(d.name)]
        jb_libs = [d for d in sl.dylibs if ".jbroot" in d.name]
        for d in rh_libs:
            rep.info(rel, "%s 隐根依赖：%s%s" % (arch, d.name, "（已弱链接）" if d.is_weak else ""))
        for d in jb_libs:
            rep.info(rel, "%s .jbroot 路径依赖：%s" % (arch, d.name))
        imps = find_jbroot_symbols(sl)
        for imp in imps:
            rep.info(rel, "%s 导入 %s（%s）" % (
                arch, imp.name, "弱引用" if imp.weak else "强引用"))
        if imps:
            stub_map = sl.stub_slot_map()
            n = 0
            for imp in imps:
                for slot in sl.import_slots(imp.index):
                    n += len(stub_map.get(slot, []))
            rep.info(rel, "%s jbroot 调用桩 %d 个" % (arch, n))
