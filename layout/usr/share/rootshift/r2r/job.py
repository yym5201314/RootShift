"""转换编排：解包 -> 转换 -> control 修正 -> 重打包 -> 反向验收。"""

import os
import re
import shutil
import tempfile

from . import deb
from . import macho
from . import sign as csign
from . import convert as cv

ROOTLESS_ARCH = "iphoneos-arm64"
DROP_DEPENDS = ("roothide", "com.axs.compatibility", "libhide2less")


def _read_control(ctrl_dir):
    path = os.path.join(ctrl_dir, "control")
    if not os.path.exists(path):
        for n in os.listdir(ctrl_dir):
            if n.lower() == "control":
                path = os.path.join(ctrl_dir, n)
                break
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def _write_control(ctrl_dir, text):
    path = os.path.join(ctrl_dir, "control")
    if not os.path.exists(path):
        for n in os.listdir(ctrl_dir):
            if n.lower() == "control":
                path = os.path.join(ctrl_dir, n)
                break
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def fix_control(ctrl_dir, rep, bump=False):
    text = _read_control(ctrl_dir)
    lines = text.split("\n")
    out = []
    changed = []
    for line in lines:
        if line.startswith("Architecture:"):
            cur = line.split(":", 1)[1].strip()
            if cur != ROOTLESS_ARCH:
                out.append("Architecture: " + ROOTLESS_ARCH)
                changed.append("Architecture %s -> %s" % (cur, ROOTLESS_ARCH))
                continue
        elif line.startswith("Depends:"):
            deps = [d.strip() for d in line.split(":", 1)[1].split(",") if d.strip()]
            keep = [d for d in deps if not any(k in d.lower() for k in DROP_DEPENDS)]
            dropped = [d for d in deps if d not in keep]
            if dropped:
                changed.append("Depends 去掉：%s" % ", ".join(dropped))
            out.append("Depends: " + (", ".join(keep) if keep else ""))
            continue
        elif line.startswith("Version:") and bump:
            cur = line.split(":", 1)[1].strip()
            new = _bump_version(cur)
            if new != cur:
                out.append("Version: " + new)
                changed.append("Version %s -> %s" % (cur, new))
                continue
        out.append(line)
    _write_control(ctrl_dir, "\n".join(out))
    for c in changed:
        rep.patches.append(("control", "-", "-", c))
    return changed


def _bump_version(v):
    m = re.match(r"^(.*?)-(\d+)$", v)
    if m:
        return "%s-%d" % (m.group(1), int(m.group(2)) + 1)
    return v + "-1"


SKIP_SCRIPT_PATHS = {"/bin/sh", "/bin/bash", "/usr/bin/env", "/usr/bin/python",
                     "/usr/bin/python3", "/usr/bin/perl", "/bin/launchctl"}
SCRIPT_PATH_RE = re.compile(r"(?<![\w/.])(/(?:usr|Library|Applications|etc|bin|sbin|opt)/[\w./+@-]*)")


def fix_scripts(ctrl_dir, tree_root, rep):
    """安装脚本里的绝对路径加 /var/jb 前缀（rootless 下 /usr 等是只读系统卷）。"""
    touched = 0
    for name in ("preinst", "postinst", "prerm", "postrm", "extrainst_"):
        path = os.path.join(ctrl_dir, name)
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")
        out = []
        changed = 0
        for i, line in enumerate(lines):
            if i == 0 and line.startswith("#!"):
                out.append(line)
                continue
            if line.lstrip().startswith("#"):
                out.append(line)
                continue

            def repl(m):
                p = m.group(1).rstrip(".")
                if p in SKIP_SCRIPT_PATHS:
                    return m.group(0)
                if cv.classify_path(p, tree_root) != "prefix":
                    return m.group(0)
                return cv.ROOTLESS_ROOT + p
            new = SCRIPT_PATH_RE.sub(repl, line)
            if new != line:
                changed += 1
            out.append(new)
        if changed:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(out))
            os.chmod(path, 0o755)
            rep.patches.append((name, "-", "-", "脚本里 %d 行路径加上 /var/jb" % changed))
            touched += 1
    if not touched:
        rep.info("scripts", "安装脚本里没有需要改写的绝对路径")
    return touched


def unpack(deb_path, tmp):
    info = deb.read_deb(deb_path)
    ctrl_name, ctrl_body = info["control"]
    data_name, data_body = info["data"]
    ctrl_dir = os.path.join(tmp, "control")
    data_dir = os.path.join(tmp, "data")
    deb.extract_tar(deb.decompress(ctrl_name, ctrl_body), ctrl_dir)
    deb.extract_tar(deb.decompress(data_name, data_body), data_dir)
    return {
        "ctrl_dir": ctrl_dir,
        "data_dir": data_dir,
        "ctrl_comp": deb.comp_kind(ctrl_name),
        "data_comp": deb.comp_kind(data_name),
    }


def detect_tree_layout(data_dir, rep):
    """判断数据树是 roothide 布局（Library/...）还是已 rootless（var/jb/...）。"""
    entries = set(os.listdir(data_dir))
    if "var" in entries and os.path.isdir(os.path.join(data_dir, "var", "jb")):
        rep.info("data", "数据树已是 rootless 布局（var/jb）")
        return "rootless"
    rep.info("data", "数据树为隐根布局（包根直属 Library/usr 等）")
    return "roothide"


def run_convert(deb_path, out_path, bump=False, dry=False, scripts=False):
    rep = cv.Report()
    tmp = tempfile.mkdtemp(prefix="r2r-")
    try:
        u = unpack(deb_path, tmp)
        layout = detect_tree_layout(u["data_dir"], rep)
        ctx = cv.Ctx(rep, u["data_dir"], {})

        targets = list(cv.iter_macho(u["data_dir"]))
        rep.info("scan", "发现 %d 个 Mach-O 文件" % len(targets))
        touched = 0
        for p in targets:
            rel = os.path.relpath(p, u["data_dir"])
            if cv.convert_macho(p, rel, ctx, dry=dry):
                touched += 1
        rep.info("convert", "改写二进制 %d 个" % touched)

        fix_control(u["ctrl_dir"], rep, bump=bump)
        if scripts:
            fix_scripts(u["ctrl_dir"], u["data_dir"], rep)

        if dry:
            rep.info("convert", "dry-run：未写出文件")
            return rep, None

        data_tar = deb.build_tar(u["data_dir"])
        ctrl_tar = deb.build_tar_raw(u["ctrl_dir"])
        deb.build_deb(data_tar, ctrl_tar, out_path,
                      data_comp=u["data_comp"] if u["data_comp"] != "none" else "xz",
                      ctrl_comp=u["ctrl_comp"] if u["ctrl_comp"] != "none" else "gz")
        rep.info("package", "输出：%s" % os.path.basename(out_path))
        verify_out(out_path, rep)
        return rep, out_path
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def verify_out(deb_path, rep):
    """反向解包验收：逐个二进制验签、检查残留依赖。"""
    tmp = tempfile.mkdtemp(prefix="r2r-v-")
    try:
        u = unpack(deb_path, tmp)
        bad = 0
        total = 0
        for p in cv.iter_macho(u["data_dir"]):
            rel = os.path.relpath(p, u["data_dir"])
            try:
                fat = macho.FatBinary(open(p, "rb").read())
            except macho.MachOError as e:
                rep.error(rel, "成品解析失败：%s" % e)
                continue
            for sl in fat.slices:
                total += 1
                for r in csign.verify(sl):
                    if r["mismatch"] == -1:
                        rep.warn(rel, "%s 未知 hashType，无法验证" % sl.arch_name)
                    elif r["mismatch"]:
                        bad += 1
                        rep.error(rel, "%s 页哈希不匹配 %d 页" % (sl.arch_name, r["mismatch"]))
                for d in sl.dylibs:
                    if cv.is_roothide_lib(d.name) and not d.is_weak:
                        rep.error(rel, "%s 仍有强链接隐根依赖：%s" % (sl.arch_name, d.name))
                for imp in cv.find_jbroot_symbols(sl):
                    if not imp.weak:
                        rep.error(rel, "%s 仍有强引用符号：%s" % (sl.arch_name, imp.name))
        if not rep.has_error:
            rep.info("verify", "全部 %d 个切片页哈希回验通过" % total)
        return bad == 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_scan(deb_path):
    rep = cv.Report()
    tmp = tempfile.mkdtemp(prefix="r2r-s-")
    try:
        u = unpack(deb_path, tmp)
        layout = detect_tree_layout(u["data_dir"], rep)
        ctx = cv.Ctx(rep, u["data_dir"], {})
        targets = list(cv.iter_macho(u["data_dir"]))
        rep.info("scan", "Mach-O 文件 %d 个" % len(targets))
        need = False
        for p in targets:
            rel = os.path.relpath(p, u["data_dir"])
            try:
                fat = macho.FatBinary(open(p, "rb").read())
            except macho.MachOError as e:
                rep.warn(rel, "解析失败：%s" % e)
                continue
            for sl in fat.slices:
                rep.files.append((rel, sl.arch_name, csign.summary(sl)))
                for d in sl.dylibs:
                    if cv.is_roothide_lib(d.name):
                        need = True
                        rep.info(rel, "%s 隐根依赖 %s%s" % (
                            sl.arch_name, d.name, "（弱链接）" if d.is_weak else "（强链接）"))
                    elif ".jbroot" in d.name:
                        need = True
                        rep.info(rel, "%s 隐根路径依赖 %s" % (sl.arch_name, d.name))
                for imp in cv.find_jbroot_symbols(sl):
                    need = True
                    rep.info(rel, "%s 导入 %s%s" % (
                        sl.arch_name, imp.name, "（弱引用）" if imp.weak else "（强引用）"))
        ctrl = _read_control(u["ctrl_dir"])
        for line in ctrl.split("\n"):
            if line.startswith(("Architecture:", "Depends:", "Version:")):
                rep.info("control", line.strip())
        arch_line = [l for l in ctrl.split("\n") if l.startswith("Architecture:")]
        if arch_line and "arm64e" in arch_line[0]:
            need = True
        rep.info("结论", "需要转换" if need else "已是无根版，无需转换")
        return rep
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
