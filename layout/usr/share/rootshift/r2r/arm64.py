"""arm64 指令解码/编码（只覆盖转换流程用到的少量指令）。"""

RET = 0xD65F03C0
RETAB = 0xD65F0FFF
RETAA = 0xD65F0BFF
NOP = 0xD503201F


def _sx(v, bits):
    if v & (1 << (bits - 1)):
        v -= (1 << bits)
    return v


# ---------- ADRP ----------
def is_adrp(ins):
    return (ins & 0x9F000000) == 0x90000000


def adrp_dec(ins, pc):
    """返回 (rd, target)。target 为页基址。"""
    rd = ins & 0x1F
    immlo = (ins >> 29) & 3
    immhi = (ins >> 5) & 0x7FFFF
    imm = _sx((immhi << 2) | immlo, 21)
    return rd, (pc & ~0xFFF) + (imm << 12)


def adrp_enc(ins, pc, target):
    """保持 Rd 不变，把目标页改成 target。"""
    delta = (target - (pc & ~0xFFF)) >> 12
    if delta < -(1 << 20) or delta >= (1 << 20):
        raise ValueError("adrp 目标超出 4GB 范围")
    imm21 = delta & 0x1FFFFF
    immlo = imm21 & 3
    immhi = (imm21 >> 2) & 0x7FFFF
    return (ins & 0x9F00001F) | (immlo << 29) | (immhi << 5)


# ---------- ADD/SUB immediate ----------
def is_add_imm(ins):
    return (ins & 0xFF000000) == 0x91000000


def is_sub_imm(ins):
    return (ins & 0xFF000000) == 0xD1000000


def addsub_dec(ins):
    """返回 (rd, rn, value)。value 已按 shift 展开（SUB 返回正值）。"""
    shift = (ins >> 22) & 3
    imm12 = (ins >> 10) & 0xFFF
    rn = (ins >> 5) & 0x1F
    rd = ins & 0x1F
    return rd, rn, imm12 << (12 * shift)


def add_imm_enc(ins, value):
    """重新编码 ADD/SUB imm 的立即数（只支持 shift=0 的 12 位范围）。"""
    if value < 0 or value > 0xFFF:
        raise ValueError("立即数超出 12 位无移范围")
    return (ins & ~(0xFFF << 10)) | (value << 10)


# ---------- LDR ----------
def is_ldr_uoff(ins):
    """LDR (immediate, unsigned offset, 64-bit)"""
    return (ins & 0xFFC00000) == 0xF9400000


def ldr_uoff_dec(ins):
    imm12 = (ins >> 10) & 0xFFF
    rn = (ins >> 5) & 0x1F
    rt = ins & 0x1F
    return rt, rn, imm12 * 8


def is_ldr_literal(ins):
    return (ins & 0xFF000000) == 0x58000000


def ldr_literal_dec(ins, pc):
    rt = ins & 0x1F
    off = _sx((ins >> 5) & 0x7FFFF, 19) << 2
    return rt, pc + off


# ---------- 分支 ----------
def is_bl(ins):
    return (ins & 0xFC000000) == 0x94000000


def bl_dec(ins, pc):
    return pc + (_sx(ins & 0x3FFFFFF, 26) << 2)


def is_b(ins):
    return (ins & 0xFC000000) == 0x14000000


def b_dec(ins, pc):
    return pc + (_sx(ins & 0x3FFFFFF, 26) << 2)


def b_enc(ins, pc, target):
    off = (target - pc) >> 2
    if off < -(1 << 25) or off >= (1 << 25):
        raise ValueError("b 目标超出范围")
    return (ins & 0xFC000000) | (off & 0x3FFFFFF)


def is_br(ins):
    return (ins & 0xFFFFFC1F) == 0xD61F0000


def is_blr(ins):
    return (ins & 0xFFFFFC1F) == 0xD63F0000


def br_reg(ins):
    return (ins >> 5) & 0x1F


def is_ret(ins):
    return (ins & 0xFFFFFC1F) == 0xD65F0000


def is_adr(ins):
    return (ins & 0x9F000000) == 0x10000000


def adr_dec(ins, pc):
    rd = ins & 0x1F
    immlo = (ins >> 29) & 3
    immhi = (ins >> 5) & 0x7FFFF
    return rd, pc + _sx((immhi << 2) | immlo, 21)


def is_movz(ins):
    return (ins & 0xFF800000) == 0xD2800000


def mov_imm(rd, imm, sf=1):
    """MOVZ Xd/Rd, #imm（16 位内）"""
    return (0xD2800000 if sf else 0x52800000) | ((imm & 0xFFFF) << 5) | rd
