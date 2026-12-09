"""deb 读写：ar 容器 + control.tar/data.tar 解压与重打包。

压缩格式支持 gz / xz / lzma / bz2 / zst / 无压缩。
zst 走系统 zstd 命令（标准库没有 zstd）。
"""

import bz2
import gzip
import io
import lzma
import os
import shutil
import struct
import subprocess
import tarfile
import tempfile

AR_MAGIC = b"!<arch>\n"


class DebError(Exception):
    pass


def _ar_members(data):
    if not data.startswith(AR_MAGIC):
        raise DebError("不是 ar 归档（不是合法 deb）")
    pos = len(AR_MAGIC)
    out = []
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        if hdr[58:60] != b"`\n":
            break
        name = hdr[0:16].decode("utf-8", "replace").strip()
        if name.endswith("/"):
            name = name[:-1]
        try:
            size = int(hdr[48:58].decode("ascii").strip())
        except ValueError:
            break
        body_off = pos + 60
        out.append((name, body_off, size))
        pos = body_off + size
        if pos % 2:
            pos += 1
    if not out:
        raise DebError("ar 归档里没有成员")
    return out


def read_deb(path):
    """返回 {'debian-binary': bytes, 'control': (name, bytes), 'data': (name, bytes)}"""
    with open(path, "rb") as f:
        data = f.read()
    mem = _ar_members(data)
    res = {"members": [m[0] for m in mem]}
    for name, off, size in mem:
        body = data[off:off + size]
        if name.startswith("debian-binary"):
            res["debian-binary"] = body
        elif name.startswith("control.tar"):
            res["control"] = (name, body)
        elif name.startswith("data.tar"):
            res["data"] = (name, body)
    if "control" not in res or "data" not in res:
        raise DebError("deb 缺少 control.tar 或 data.tar")
    return res


def decompress(name, body):
    """按扩展名解压，返回 tar 的 bytes。"""
    if name.endswith(".gz"):
        return gzip.decompress(body)
    if name.endswith(".xz"):
        return lzma.decompress(body, format=lzma.FORMAT_XZ)
    if name.endswith(".lzma"):
        return lzma.decompress(body, format=lzma.FORMAT_ALONE)
    if name.endswith(".bz2"):
        return bz2.decompress(body)
    if name.endswith(".zst"):
        p = subprocess.run(["zstd", "-d", "-c"], input=body,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if p.returncode != 0:
            raise DebError("zstd 解压失败：%s" % p.stderr.decode("utf-8", "replace"))
        return p.stdout
    if name.endswith(".tar"):
        return body
    raise DebError("未知压缩格式：%s" % name)


def compress(kind, raw):
    if kind == "gz":
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=0) as g:
            g.write(raw)
        return buf.getvalue()
    if kind == "xz":
        return lzma.compress(raw, format=lzma.FORMAT_XZ, preset=6)
    if kind == "lzma":
        return lzma.compress(raw, format=lzma.FORMAT_ALONE)
    if kind == "bz2":
        return bz2.compress(raw, 9)
    if kind == "zst":
        p = subprocess.run(["zstd", "-19", "-c", "-q"], input=raw,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if p.returncode != 0:
            raise DebError("zstd 压缩失败")
        return p.stdout
    if kind == "none":
        return raw
    raise DebError("未知压缩类型：%s" % kind)


def comp_kind(name):
    for k in ("gz", "xz", "lzma", "bz2", "zst"):
        if name.endswith("." + k):
            return k
    return "none"


def extract_tar(raw, dest):
    """安全解包：拒绝绝对路径与 .. 穿透，保留权限/链接。"""
    os.makedirs(dest, exist_ok=True)
    tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    for m in tf.getmembers():
        p = m.name
        while p.startswith("./"):
            p = p[2:]
        if p.startswith("/"):
            p = p.lstrip("/")
        norm = os.path.normpath(p) if p else "."
        if norm == ".":
            continue
        if norm.startswith("..") or os.path.isabs(norm):
            raise DebError("tar 条目越界：%s" % m.name)
        target = os.path.join(dest, norm) if norm != "." else dest
        # 防止符号链接穿透
        parent = os.path.dirname(target) or dest
        real_dest = os.path.realpath(dest)
        if not os.path.realpath(parent).startswith(real_dest):
            raise DebError("tar 条目越界：%s" % m.name)
        if m.isdir():
            os.makedirs(target, exist_ok=True)
            os.chmod(target, m.mode & 0o7777)
        elif m.issym():
            if os.path.lexists(target):
                os.unlink(target)
            os.symlink(m.linkname, target)
        elif m.islnk():
            src = os.path.join(dest, m.linkname.lstrip("./"))
            if os.path.lexists(target):
                os.unlink(target)
            if os.path.exists(src):
                os.link(src, target)
        elif m.isfile():
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            with tf.extractfile(m) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.chmod(target, m.mode & 0o7777)
    tf.close()


def _walk_tree(root):
    """按 dpkg 期望的顺序产出条目：目录优先、其余按名排序。"""
    entries = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir != ".":
            entries.append((rel_dir, "dir", None))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if os.path.islink(full):
                entries.append((rel, "sym", os.readlink(full)))
            else:
                entries.append((rel, "file", full))
    return entries


def build_tar(root, uid=0, gid=0, uname="root", gname="wheel", prefix="var/jb/"):
    """把目录打成 tar。

    prefix: 数据树条目名前缀。无根 dpkg 靠它把文件落进 /var/jb。
            已带 var/jb 的路径不会再重复加。
    """
    buf = io.BytesIO()
    tf = tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT)

    def add(name, type_, extra, mode=0o644, size=0, link=""):
        ti = tarfile.TarInfo(name)
        ti.type = type_
        ti.mode = mode
        ti.uid = uid
        ti.gid = gid
        ti.uname = uname
        ti.gname = gname
        ti.mtime = 0
        ti.linkname = link
        ti.size = size
        return ti

    def norm(rel):
        rel = rel.replace(os.sep, "/")
        if prefix and not rel.startswith(prefix):
            rel = prefix + rel
        return "./" + rel

    dirs = set()
    for entry in _walk_tree(root):
        rel, kind, extra = entry
        name = norm(rel)
        # 补齐父目录条目
        parts = name.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            if parent and parent not in dirs:
                dirs.add(parent)
                tf.addfile(add(parent, tarfile.DIRTYPE, None, mode=0o755))

        if kind == "dir":
            if name not in dirs:
                dirs.add(name)
                st = os.stat(os.path.join(root, rel))
                tf.addfile(add(name, tarfile.DIRTYPE, None, mode=st.st_mode & 0o7777))
        elif kind == "sym":
            tf.addfile(add(name, tarfile.SYMTYPE, None, mode=0o777, link=extra))
        else:
            st = os.stat(extra)
            with open(extra, "rb") as f:
                data = f.read()
            ti = add(name, tarfile.REGTYPE, None, mode=st.st_mode & 0o7777, size=len(data))
            tf.addfile(ti, io.BytesIO(data))
    # 补上根目录条目
    if prefix:
        parts = prefix.rstrip("/").split("/")
        for i in range(1, len(parts) + 1):
            p = "/".join(parts[:i])
            if p not in dirs:
                dirs.add(p)
    tf.close()
    return buf.getvalue()


def build_tar_raw(root, uid=0, gid=0, uname="root", gname="wheel"):
    """control.tar 用：不加前缀。"""
    return build_tar(root, uid, gid, uname, gname, prefix="")


def build_deb(data_tar, control_tar, out_path, data_comp="xz", ctrl_comp="xz"):
    """按 deb 规范拼 ar 容器。"""
    d = compress(data_comp, data_tar)
    c = compress(ctrl_comp, control_tar)
    parts = []
    parts.append(("debian-binary", b"2.0\n"))
    parts.append(("control.tar." + ctrl_comp, c))
    parts.append(("data.tar." + data_comp, d))

    out = bytearray(AR_MAGIC)
    for name, body in parts:
        hdr = "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n".format(
            name, "0", "0", "0", "100644", str(len(body))).encode("ascii")
        out += hdr
        out += body
        if len(body) % 2:
            out += b"\n"
    with open(out_path, "wb") as f:
        f.write(bytes(out))
    return out_path
