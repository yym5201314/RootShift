/* 代码签名：重算 CodeDirectory 页哈希（只动页哈希，不重建签名结构） */
#ifndef AXS_RS_SIGN_H
#define AXS_RS_SIGN_H

#include "axs_rs.h"
#include "axs_rs_macho.h"

/* 把每个切片每条 CodeDirectory 的页哈希重算一遍；失败写 ERROR 到 report */
int axs_sign_resign(axs_slice *sl, axs_report *rep, const char *rel);

/* 回验：mismatch 累计不匹配页数，unknown 累计无法验证的 hashType 数 */
int axs_sign_verify(const axs_slice *sl, long *mismatch, long *unknown);

/* 一行摘要：SHA-256/107页 + SHA-1/107页 */
void axs_sign_summary(const axs_slice *sl, axs_buf *out);

#endif
