/* 转换编排：解包 -> 转换 -> control 修正 -> 重打包 -> 反向验收 */
#ifndef AXS_RS_JOB_H
#define AXS_RS_JOB_H

#include "axs_rs.h"
#include "axs_rs_deb.h"

int axs_job_scan(const char *deb, axs_report *rep);

/* 成功返回 0；out_path 为成品路径（dry-run 时为 NULL） */
int axs_job_convert(const char *deb, const char *out, const axs_opts *opts,
                    axs_report *rep, char **out_path);

#endif
