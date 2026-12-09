"""代码签名：重算 CodeDirectory 页哈希 / 回验签名。

只处理页哈希（SHA-1 / SHA-256 / SHA-384 三种 CodeDirectory），
Requirements / Entitlements / DER 等特殊槽原样保留，不重建签名结构。
所有改动都是原地等长，所以 codeLimit 与前缀标识不发生变化。
"""

import hashlib
import struct

HASH_ALGOS = {
    1: (hashlib.sha1, 20),
    2: (hashlib.sha256, 32),
    3: (hashlib.sha384, 48),
    4: (hashlib.sha384, 48),  # SHA-384 truncated
}


class SignError(Exception):
    pass


def _pages(slice_obj):
    """产出 (blob_off, hash_off, hash_size, hash_type, n_code, code_limit, page_size)"""
    cs = slice_obj.codesign()
    if cs is None:
        return []
    d = slice_obj.data
    out = []
    for ent in cs["entries"]:
        if ent["magic"] != 0xFADE0C02:
            continue
        blob = ent["off"]
        (ver, flags, hash_off, ident_off, n_special, n_code,
         code_limit) = struct.unpack(">IIIIIII", d[blob + 8:blob + 36])
        hash_size, hash_type, platform, page_size_exp = struct.unpack(">BBBB", d[blob + 36:blob + 40])
        out.append({
            "blob": blob, "hash_off": hash_off, "hash_size": hash_size,
            "hash_type": hash_type, "n_code": n_code, "code_limit": code_limit,
            "page_size": 1 << page_size_exp, "ident": _cstr(d, blob + ident_off),
        })
    return out


def _cstr(d, pos):
    end = d.find(b"\x00", pos)
    return d[pos:end].decode("utf-8", "replace") if end > 0 else ""


def verify(slice_obj):
    """返回 [{hash_type, ident, pages, mismatch, code_limit}]。"""
    d = slice_obj.data
    res = []
    for p in _pages(slice_obj):
        algo = HASH_ALGOS.get(p["hash_type"], (None, None))[0]
        if algo is None:
            res.append({"hash_type": p["hash_type"], "ident": p["ident"],
                        "pages": p["n_code"], "mismatch": -1, "code_limit": p["code_limit"]})
            continue
        ps = p["page_size"]
        bad = 0
        for i in range(p["n_code"]):
            start = i * ps
            if start >= p["code_limit"]:
                break
            end = min(start + ps, p["code_limit"])
            h = algo(d[start:end]).digest()[:p["hash_size"]]
            rec = d[p["blob"] + p["hash_off"] + i * p["hash_size"]:
                    p["blob"] + p["hash_off"] + (i + 1) * p["hash_size"]]
            if h != rec:
                bad += 1
        res.append({"hash_type": p["hash_type"], "ident": p["ident"],
                    "pages": p["n_code"], "mismatch": bad, "code_limit": p["code_limit"]})
    return res


def resign(slice_obj):
    """重算全部页哈希，返回改动统计。"""
    d = slice_obj.data  # bytearray，原地修改
    stats = []
    for p in _pages(slice_obj):
        algo = HASH_ALGOS.get(p["hash_type"], (None, None))[0]
        if algo is None:
            raise SignError("不支持的 hashType=%d" % p["hash_type"])
        ps = p["page_size"]
        for i in range(p["n_code"]):
            start = i * ps
            if start >= p["code_limit"]:
                break
            end = min(start + ps, p["code_limit"])
            h = algo(d[start:end]).digest()[:p["hash_size"]]
            d[p["blob"] + p["hash_off"] + i * p["hash_size"]:
              p["blob"] + p["hash_off"] + (i + 1) * p["hash_size"]] = h
        stats.append({"hash_type": p["hash_type"], "ident": p["ident"], "pages": p["n_code"]})
    return stats


def summary(slice_obj):
    """一行摘要：arm64 · SHA-256 · 107 页"""
    parts = []
    for p in _pages(slice_obj):
        name = {1: "SHA-1", 2: "SHA-256", 3: "SHA-384"}.get(p["hash_type"], str(p["hash_type"]))
        parts.append("%s/%d页" % (name, p["n_code"]))
    return " + ".join(parts) if parts else "无签名"
