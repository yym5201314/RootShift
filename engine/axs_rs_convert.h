/* 转换主流程：依赖弱化、jbroot 调用直通、路径改写 */
#ifndef AXS_RS_CONVERT_H
#define AXS_RS_CONVERT_H

#include "axs_rs.h"

int axs_is_roothide_lib(const char *name);

/* 0=keep 1=prefix 2=unknown */
int axs_classify_path(const char *path, const char *tree_root);

/* 遍历数据树，返回处理统计 */
void axs_convert_tree(const char *root, const char *tree_root, axs_report *rep,
                      int dry, int *out_files, int *out_touched);

/* 只读分析（scan 用） */
void axs_scan_tree(const char *root, axs_report *rep, int *out_files, int *out_need);

/* 反向验收：检查成品里的页哈希与残留强依赖 */
void axs_verify_tree(const char *root, axs_report *rep, int *out_slices);

#endif
