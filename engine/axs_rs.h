/*
 * axs_rs.h —— RootShift 原生转换引擎公共定义
 *
 * 引擎只做三件事：
 *   1. dpkg-deb 解包 / 重打包
 *   2. Mach-O 路径改写（依赖、jbroot 调用点）
 *   3. 代码签名页哈希重算
 * 不依赖 Python、不需要 ldid，也不改动 load command 布局。
 */
#ifndef AXS_RS_H
#define AXS_RS_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdarg.h>

#define AXS_RS_ROOTLESS_ROOT "/var/jb"

/* ---------- 字节缓冲 ---------- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} axs_buf;

void axs_buf_init(axs_buf *b);
void axs_buf_free(axs_buf *b);
void axs_buf_reset(axs_buf *b);
int axs_buf_append(axs_buf *b, const void *data, size_t len);
int axs_buf_puts(axs_buf *b, const char *s);
int axs_buf_printf(axs_buf *b, const char *fmt, ...);

/* ---------- 报告 ---------- */
typedef struct {
    char *level;      /* INFO / WARN / ERROR */
    char *scope;
    char *msg;
} axs_finding;

typedef struct {
    char *file;
    char *arch;
    char *addr;
    char *what;
} axs_patch;

typedef struct {
    char *arch;
    char *path;
    char *status;
} axs_path_item;

typedef struct {
    axs_finding *findings;
    size_t nfindings, capfindings;
    axs_patch *patches;
    size_t npatches, cappatches;
    axs_path_item *paths;
    size_t npaths, cappaths;
    int has_error;
} axs_report;

void axs_report_init(axs_report *r);
void axs_report_free(axs_report *r);
void axs_report_add(axs_report *r, const char *level, const char *scope, const char *fmt, ...);
void axs_report_info(axs_report *r, const char *scope, const char *fmt, ...);
void axs_report_warn(axs_report *r, const char *scope, const char *fmt, ...);
void axs_report_error(axs_report *r, const char *scope, const char *fmt, ...);
void axs_report_patch(axs_report *r, const char *file, const char *arch,
                      const char *addr, const char *fmt, ...);
void axs_report_path(axs_report *r, const char *arch, const char *path, const char *fmt, ...);

/* ---------- 工具函数 ---------- */
char *axs_strdup(const char *s);
char *axs_asprintf(const char *fmt, ...);
int axs_str_ieq(const char *a, const char *b);
int axs_str_istarts(const char *s, const char *prefix);
int axs_str_iends(const char *s, const char *suffix);
const char *axs_stristr(const char *hay, const char *needle);
char *axs_stristr_ci(const char *hay, const char *needle);
void axs_strlower(char *s);

char *axs_path_join(const char *a, const char *b);
const char *axs_path_basename(const char *path);
char *axs_path_dirname(const char *path);
int axs_path_exists(const char *path);
int axs_path_is_dir(const char *path);
int axs_mkdir_p(const char *path, unsigned mode);
char *axs_mkdtemp(const char *prefix);
int axs_rm_rf(const char *path);

uint8_t *axs_read_file(const char *path, size_t *out_len);
int axs_write_file(const char *path, const void *data, size_t len);
int axs_file_size(const char *path, size_t *out_size);
int axs_is_macho_file(const char *path);
int axs_rename_path(const char *from, const char *to);

/* 目录列举：返回 malloc 的字符串数组，调用者用 axs_free_list 释放 */
int axs_list_dir(const char *path, char ***out_names, size_t *out_count);
void axs_free_list(char **names, size_t count);

/* 执行子进程并抓取 stdout+stderr；返回 0 表示成功启动并正常退出 */
int axs_spawn_capture(char *const argv[], const char *cwd, axs_buf *out, int *status);
char *axs_find_tool(const char *name, const char *const *extra_dirs);

#endif
