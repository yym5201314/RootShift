#include "axs_rs_deb.h"
#include "axs_rs_convert.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const kDropDepends[] = {
    "roothide", "com.axs.compatibility", "libhide2less", NULL
};

static const char *const kScriptNames[] = {
    "preinst", "postinst", "prerm", "postrm", "extrainst_", NULL
};

static const char *const kSkipScriptPaths[] = {
    "/bin/sh", "/bin/bash", "/usr/bin/env", "/usr/bin/python",
    "/usr/bin/python3", "/usr/bin/perl", "/bin/launchctl", NULL
};

/* ---------- ar 头：取原包压缩格式 ---------- */

static char *axs_ar_member_name(const uint8_t *data, size_t len, const char *want_prefix) {
    if (len < 8 || memcmp(data, "!<arch>\n", 8) != 0) return NULL;
    size_t pos = 8;
    while (pos + 60 <= len) {
        const uint8_t *hdr = data + pos;
        if (hdr[58] != '`' || hdr[59] != '\n') break;
        char name[17];
        size_t i = 0;
        for (; i < 16 && hdr[i] && hdr[i] != ' '; i++) name[i] = (char)hdr[i];
        name[i] = '\0';
        size_t name_len = strlen(name);
        if (name_len && name[name_len - 1] == '/') name[name_len - 1] = '\0';
        char sizebuf[11];
        memcpy(sizebuf, hdr + 48, 10);
        sizebuf[10] = '\0';
        long long size = atoll(sizebuf);
        if (size < 0) break;
        if (strncmp(name, want_prefix, strlen(want_prefix)) == 0) {
            char *out = axs_strdup(name);
            return out;
        }
        pos += 60 + (size_t)size;
        if (pos % 2) pos++;
    }
    return NULL;
}

static void axs_comp_kind(const char *member, char *out, size_t out_len) {
    static const char *const kinds[] = {"gz", "xz", "lzma", "bz2", "zst", NULL};
    snprintf(out, out_len, "none");
    if (!member) return;
    size_t n = strlen(member);
    for (size_t i = 0; kinds[i]; i++) {
        size_t k = strlen(kinds[i]);
        if (n > k + 1 && member[n - k - 1] == '.' && strcmp(member + n - k, kinds[i]) == 0) {
            snprintf(out, out_len, "%s", kinds[i]);
            return;
        }
    }
}

/* ---------- 解包 / 打包 ---------- */

int axs_deb_compression(const char *deb, char **ctrl_comp, char **data_comp) {
    if (ctrl_comp) *ctrl_comp = NULL;
    if (data_comp) *data_comp = NULL;
    size_t len = 0;
    uint8_t *data = axs_read_file(deb, &len);
    if (!data) return -1;
    char *n1 = axs_ar_member_name(data, len, "control.tar");
    char *n2 = axs_ar_member_name(data, len, "data.tar");
    free(data);
    if (!n1 || !n2) {
        free(n1);
        free(n2);
        return -1;
    }
    char ckind[16], dkind[16];
    axs_comp_kind(n1, ckind, sizeof(ckind));
    axs_comp_kind(n2, dkind, sizeof(dkind));
    if (ctrl_comp) *ctrl_comp = axs_strdup(ckind);
    if (data_comp) *data_comp = axs_strdup(dkind);
    free(n1);
    free(n2);
    return 0;
}

int axs_deb_unpack(const char *deb, const char *dest, axs_report *rep,
                   char **ctrl_comp, char **data_comp) {
    char *dpkgdeb = axs_find_tool("dpkg-deb", NULL);
    if (!dpkgdeb) {
        axs_report_error(rep, "dpkg", "找不到 dpkg-deb，无法解包（请确认越狱环境的 dpkg 完整）");
        return -1;
    }
    if (axs_deb_compression(deb, ctrl_comp, data_comp) != 0) {
        axs_report_error(rep, "dpkg", "不是合法的 deb（ar 容器里缺少 control.tar / data.tar）");
        free(dpkgdeb);
        return -1;
    }
    if (axs_mkdir_p(dest, 0755) != 0) {
        axs_report_error(rep, "dpkg", "无法创建临时目录：%s", dest);
        free(dpkgdeb);
        return -1;
    }

    char *argv[] = {dpkgdeb, (char *)"-R", (char *)deb, (char *)dest, NULL};
    axs_buf output;
    axs_buf_init(&output);
    int status = -1;
    int rc = axs_spawn_capture(argv, NULL, &output, &status);
    if (rc != 0 || status != 0) {
        axs_report_error(rep, "dpkg", "解包失败：%s", output.data ? output.data : "无法启动 dpkg-deb");
        axs_buf_free(&output);
        free(dpkgdeb);
        return -1;
    }
    axs_buf_free(&output);
    free(dpkgdeb);
    return 0;
}

static const char *axs_dpkg_comp_name(const char *kind) {
    if (!kind) return "xz";
    if (strcmp(kind, "gz") == 0) return "gzip";
    if (strcmp(kind, "xz") == 0) return "xz";
    if (strcmp(kind, "lzma") == 0) return "lzma";
    if (strcmp(kind, "bz2") == 0) return "bzip2";
    if (strcmp(kind, "zst") == 0) return "zstd";
    if (strcmp(kind, "none") == 0) return "xz";
    return "xz";
}

int axs_deb_pack(const char *dir, const char *out, const char *data_comp, axs_report *rep) {
    char *dpkgdeb = axs_find_tool("dpkg-deb", NULL);
    if (!dpkgdeb) {
        axs_report_error(rep, "dpkg", "找不到 dpkg-deb，无法打包");
        return -1;
    }
    char *zopt = axs_asprintf("-Z%s", axs_dpkg_comp_name(data_comp));
    if (!zopt) {
        free(dpkgdeb);
        return -1;
    }

    int status = -1;
    int rc = -1;
    /* 三种组合依次尝试：完整参数 -> 去掉 --root-owner-group -> 退回 xz */
    for (int attempt = 0; attempt < 3; attempt++) {
        axs_buf output;
        axs_buf_init(&output);
        char *argv[8];
        size_t n = 0;
        argv[n++] = dpkgdeb;
        argv[n++] = (char *)"-b";
        if (attempt == 0) argv[n++] = (char *)"--root-owner-group";
        argv[n++] = attempt >= 2 && strcmp(zopt, "-Zxz") != 0 ? (char *)"-Zxz" : zopt;
        argv[n++] = (char *)dir;
        argv[n++] = (char *)out;
        argv[n] = NULL;

        rc = axs_spawn_capture(argv, NULL, &output, &status);
        if (rc == 0 && status == 0) {
            axs_buf_free(&output);
            rc = 0;
            break;
        }
        const char *text = output.data ? output.data : "";
        int recoverable = strstr(text, "unknown option") || strstr(text, "unrecognized option") ||
                          strstr(text, "invalid option") || strstr(text, "unknown compression") ||
                          strstr(text, "not supported") || strstr(text, "compression");
        if (attempt < 2 && recoverable) {
            axs_buf_free(&output);
            rc = -1;
            continue;
        }
        axs_report_error(rep, "dpkg", "打包失败：%s",
                         *text ? text : "dpkg-deb 退出异常");
        axs_buf_free(&output);
        rc = -1;
        break;
    }
    free(zopt);
    free(dpkgdeb);
    return rc;
}

/* ---------- 布局 ---------- */

static char *axs_control_dir(const char *dir) {
    static const char *const names[] = {"DEBIAN", "CONTROL", "debian", "control", NULL};
    for (size_t i = 0; names[i]; i++) {
        char *path = axs_path_join(dir, names[i]);
        if (path && axs_path_is_dir(path)) return path;
        free(path);
    }
    return axs_path_join(dir, "DEBIAN");
}

int axs_deb_detect_layout(const char *dir, axs_report *rep) {
    char *jb = axs_path_join(dir, "var/jb");
    int is_rootless = jb && axs_path_is_dir(jb);
    free(jb);
    if (is_rootless) {
        axs_report_info(rep, "data", "数据树已是 rootless 布局（var/jb）");
        return 1;
    }
    axs_report_info(rep, "data", "数据树为隐根布局（包根直属 Library/usr 等）");
    return 0;
}

int axs_deb_move_into_rootless(const char *dir, axs_report *rep) {
    char *target = axs_path_join(dir, "var/jb");
    if (!target) return -1;
    if (axs_mkdir_p(target, 0755) != 0) {
        axs_report_error(rep, "data", "无法创建 %s", target);
        free(target);
        return -1;
    }

    char **names = NULL;
    size_t count = 0;
    if (axs_list_dir(dir, &names, &count) != 0) {
        free(target);
        return -1;
    }
    int failed = 0;
    for (size_t i = 0; i < count; i++) {
        const char *name = names[i];
        if (axs_str_ieq(name, "DEBIAN") || axs_str_ieq(name, "CONTROL")) continue;

        if (strcmp(name, "var") == 0) {
            /* 只把 var 下的子项搬进 var/jb/var，避免把 var 挪到自己内部 */
            char *var_dir = axs_path_join(dir, "var");
            char *var_dst = axs_path_join(target, "var");
            if (var_dir && var_dst) {
                if (axs_mkdir_p(var_dst, 0755) != 0) {
                    failed = 1;
                } else {
                    char **children = NULL;
                    size_t cn = 0;
                    if (axs_list_dir(var_dir, &children, &cn) == 0) {
                        for (size_t k = 0; k < cn; k++) {
                            if (strcmp(children[k], "jb") == 0) continue;
                            char *from = axs_path_join(var_dir, children[k]);
                            char *to = axs_path_join(var_dst, children[k]);
                            if (!from || !to || axs_rename_path(from, to) != 0) {
                                axs_report_error(rep, "data", "移动失败：var/%s", children[k]);
                                failed = 1;
                            }
                            free(from);
                            free(to);
                        }
                        axs_free_list(children, cn);
                    }
                    rmdir(var_dir);
                }
            }
            free(var_dir);
            free(var_dst);
            continue;
        }

        char *from = axs_path_join(dir, name);
        char *to = axs_path_join(target, name);
        if (!from || !to || axs_rename_path(from, to) != 0) {
            axs_report_error(rep, "data", "移动失败：%s", name);
            failed = 1;
        }
        free(from);
        free(to);
    }
    axs_free_list(names, count);
    free(target);
    return failed ? -1 : 0;
}

/* ---------- control ---------- */

static char *axs_read_text(const char *path) {
    size_t len = 0;
    uint8_t *data = axs_read_file(path, &len);
    if (!data) return NULL;
    return (char *)data;
}

static int axs_is_depends_drop(const char *dep) {
    char *low = axs_strdup(dep);
    if (!low) return 0;
    axs_strlower(low);
    int drop = 0;
    for (size_t i = 0; kDropDepends[i]; i++) {
        if (strstr(low, kDropDepends[i])) {
            drop = 1;
            break;
        }
    }
    free(low);
    return drop;
}

static char *axs_trim(const char *s) {
    while (*s == ' ' || *s == '\t') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r')) n--;
    char *out = malloc(n + 1);
    if (!out) return NULL;
    memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

static char *axs_bump_version(const char *v) {
    size_t n = strlen(v);
    size_t i = n;
    while (i > 0 && isdigit((unsigned char)v[i - 1])) i--;
    if (i > 0 && i < n && v[i - 1] == '-') {
        long long num = atoll(v + i);
        return axs_asprintf("%.*s-%lld", (int)(i - 1), v, num + 1);
    }
    return axs_asprintf("%s-1", v);
}

static char *axs_depends_join(const char *rest, axs_report *rep, char **out_dropped) {
    char *copy = axs_strdup(rest);
    if (!copy) return NULL;
    axs_buf kept;
    axs_buf dropped;
    axs_buf_init(&kept);
    axs_buf_init(&dropped);

    char *save = copy;
    while (save && *save) {
        char *comma = strchr(save, ',');
        if (comma) *comma = '\0';
        char *item = axs_trim(save);
        int next = comma != NULL;
        if (item && *item) {
            if (axs_is_depends_drop(item)) {
                if (dropped.len) axs_buf_puts(&dropped, ", ");
                axs_buf_puts(&dropped, item);
            } else {
                if (kept.len) axs_buf_puts(&kept, ", ");
                axs_buf_puts(&kept, item);
            }
        }
        free(item);
        save = next ? comma + 1 : NULL;
    }
    free(copy);
    if (dropped.len) {
        axs_report_patch(rep, "control", "-", "-", "Depends 去掉：%s", dropped.data);
    }
    if (out_dropped) *out_dropped = dropped.data ? axs_strdup(dropped.data) : NULL;
    axs_buf_free(&dropped);
    char *result = kept.data ? kept.data : axs_strdup("");
    if (!kept.data) axs_buf_free(&kept);
    return result;
}

void axs_fix_control(const char *dir, axs_report *rep, int bump) {
    char *ctrl_dir = axs_control_dir(dir);
    if (!ctrl_dir) return;
    char *path = axs_path_join(ctrl_dir, "control");
    char *text = path ? axs_read_text(path) : NULL;
    if (!text) {
        /* 大小写变体 */
        char **names = NULL;
        size_t count = 0;
        if (axs_list_dir(ctrl_dir, &names, &count) == 0) {
            for (size_t i = 0; i < count; i++) {
                if (axs_str_ieq(names[i], "control")) {
                    char *alt = axs_path_join(ctrl_dir, names[i]);
                    if (alt) {
                        text = axs_read_text(alt);
                        free(path);
                        path = alt;
                    }
                    break;
                }
            }
            axs_free_list(names, count);
        }
    }
    if (!text) {
        axs_report_warn(rep, "control", "找不到 control 文件，跳过字段修正");
        free(path);
        free(ctrl_dir);
        return;
    }

    axs_buf out;
    axs_buf_init(&out);
    char *cursor = text;
    while (cursor) {
        char *nl = strchr(cursor, '\n');
        size_t line_len = nl ? (size_t)(nl - cursor) : strlen(cursor);
        char *line = malloc(line_len + 1);
        if (!line) break;
        memcpy(line, cursor, line_len);
        line[line_len] = '\0';

        int handled = 0;
        if (strncmp(line, "Architecture:", 13) == 0) {
            char *cur = axs_trim(line + 13);
            if (cur && strcmp(cur, "iphoneos-arm64") != 0) {
                axs_buf_puts(&out, "Architecture: iphoneos-arm64");
                axs_report_patch(rep, "control", "-", "-", "Architecture %s -> iphoneos-arm64", cur);
                handled = 1;
            }
            free(cur);
        } else if (strncmp(line, "Depends:", 8) == 0) {
            char *deps = axs_depends_join(line + 8, rep, NULL);
            axs_buf_puts(&out, "Depends: ");
            if (deps) axs_buf_puts(&out, deps);
            free(deps);
            handled = 1;
        } else if (bump && strncmp(line, "Version:", 8) == 0) {
            char *cur = axs_trim(line + 8);
            if (cur) {
                char *next = axs_bump_version(cur);
                if (next && strcmp(next, cur) != 0) {
                    axs_buf_puts(&out, "Version: ");
                    axs_buf_puts(&out, next);
                    axs_report_patch(rep, "control", "-", "-", "Version %s -> %s", cur, next);
                    handled = 1;
                }
                free(next);
            }
            free(cur);
        }

        if (!handled) axs_buf_puts(&out, line);
        if (nl) axs_buf_puts(&out, "\n");
        free(line);
        cursor = nl ? nl + 1 : NULL;
    }

    if (out.data) axs_write_file(path, out.data, out.len);
    axs_buf_free(&out);
    free(text);
    free(path);
    free(ctrl_dir);
}

/* ---------- 安装脚本 ---------- */

static int axs_is_path_char(char c) {
    if (isalnum((unsigned char)c)) return 1;
    return c == '_' || c == '.' || c == '/' || c == '+' || c == '@' || c == '-';
}

static int axs_script_path_allowed(const char *path) {
    static const char *const roots[] = {
        "/usr/", "/Library/", "/Applications/", "/etc/", "/bin/", "/sbin/", "/opt/", NULL
    };
    for (size_t i = 0; roots[i]; i++) {
        if (strncmp(path, roots[i], strlen(roots[i])) == 0) return 1;
    }
    return 0;
}

static int axs_script_path_skipped(const char *path) {
    for (size_t i = 0; kSkipScriptPaths[i]; i++) {
        if (strcmp(path, kSkipScriptPaths[i]) == 0) return 1;
    }
    return 0;
}

static char *axs_rewrite_script_line(const char *line, const char *tree_root, int *changed) {
    axs_buf out;
    axs_buf_init(&out);
    size_t i = 0;
    while (line[i]) {
        if (line[i] == '/' && (i == 0 || (!isalnum((unsigned char)line[i - 1]) &&
                                          line[i - 1] != '_' && line[i - 1] != '/' &&
                                          line[i - 1] != '.'))) {
            size_t j = i + 1;
            while (line[j] && axs_is_path_char(line[j])) j++;
            size_t plen = j - i;
            char *cand = malloc(plen + 1);
            if (cand) {
                memcpy(cand, line + i, plen);
                cand[plen] = '\0';
                size_t clen = strlen(cand);
                while (clen > 0 && cand[clen - 1] == '.') cand[--clen] = '\0';
                int replace = 0;
                if (axs_script_path_allowed(cand) && !axs_script_path_skipped(cand) &&
                    axs_classify_path(cand, tree_root) == 1) {
                    replace = 1;
                }
                if (replace) {
                    axs_buf_puts(&out, AXS_RS_ROOTLESS_ROOT);
                    axs_buf_puts(&out, cand);
                    i = j;
                    *changed = 1;
                } else {
                    axs_buf_append(&out, line + i, plen);
                    i = j;
                }
                free(cand);
                continue;
            }
        }
        axs_buf_append(&out, line + i, 1);
        i++;
    }
    if (!*changed) {
        axs_buf_free(&out);
        return NULL;
    }
    return out.data;
}

void axs_fix_scripts(const char *dir, const char *tree_root, axs_report *rep) {
    char *ctrl_dir = axs_control_dir(dir);
    if (!ctrl_dir) return;
    int touched = 0;

    for (size_t i = 0; kScriptNames[i]; i++) {
        char *path = axs_path_join(ctrl_dir, kScriptNames[i]);
        if (!path) continue;
        char *text = axs_read_text(path);
        if (!text) {
            free(path);
            continue;
        }
        axs_buf out;
        axs_buf_init(&out);
        int line_changed_total = 0;
        int first = 1;
        char *cursor = text;
        while (cursor) {
            char *nl = strchr(cursor, '\n');
            size_t line_len = nl ? (size_t)(nl - cursor) : strlen(cursor);
            char *line = malloc(line_len + 1);
            if (!line) break;
            memcpy(line, cursor, line_len);
            line[line_len] = '\0';

            int skip = 0;
            if (first && strncmp(line, "#!", 2) == 0) skip = 1;
            const char *ltrim = line;
            while (*ltrim == ' ' || *ltrim == '\t') ltrim++;
            if (*ltrim == '#') skip = 1;

            if (skip) {
                axs_buf_puts(&out, line);
            } else {
                int changed = 0;
                char *rewritten = axs_rewrite_script_line(line, tree_root, &changed);
                if (rewritten) {
                    axs_buf_puts(&out, rewritten);
                    line_changed_total++;
                    free(rewritten);
                } else {
                    axs_buf_puts(&out, line);
                }
            }
            if (nl) axs_buf_puts(&out, "\n");
            free(line);
            first = 0;
            cursor = nl ? nl + 1 : NULL;
        }

        if (line_changed_total) {
            axs_write_file(path, out.data ? out.data : "", out.len);
            chmod(path, 0755);
            axs_report_patch(rep, kScriptNames[i], "-", "-",
                             "脚本里 %d 行路径加上 /var/jb", line_changed_total);
            touched++;
        }
        axs_buf_free(&out);
        free(text);
        free(path);
    }

    if (!touched) {
        axs_report_info(rep, "scripts", "安装脚本里没有需要改写的绝对路径");
    }
    free(ctrl_dir);
}

/* ---------- 输出命名 ---------- */

char *axs_default_output_path(const char *deb) {
    if (!deb) return NULL;
    char *dir = axs_path_dirname(deb);
    const char *base = axs_path_basename(deb);
    char *stem = axs_strdup(base);
    if (!stem) {
        free(dir);
        return NULL;
    }
    char *dot = strrchr(stem, '.');
    char *ext = NULL;
    if (dot) {
        ext = axs_strdup(dot);
        *dot = '\0';
    }
    if (!ext || !axs_str_ieq(ext, ".deb")) {
        char *name = axs_asprintf("%s_rootless.deb", stem);
        char *out = name ? axs_path_join(dir, name) : NULL;
        free(name);
        free(stem);
        free(ext);
        free(dir);
        return out;
    }

    char *new_stem = NULL;
    /* pkg_version_arch */
    char *last = strrchr(stem, '_');
    if (last) {
        char *mid = last;
        while (mid > stem && mid[-1] != '_') mid--;
        if (mid > stem && mid[-1] == '_') {
            mid--; /* 指向中间的 '_' */
            char *arch = last + 1;
            if (*stem && mid > stem && last > mid + 1 && arch[0] &&
                axs_str_istarts(arch, "iphoneos-arm")) {
                new_stem = axs_asprintf("%.*s_iphoneos-arm64", (int)(last - stem), stem);
            }
        }
    }
    if (!new_stem) new_stem = axs_asprintf("%s_rootless", stem);

    char *name = axs_asprintf("%s.deb", new_stem);
    char *out = name ? axs_path_join(dir, name) : NULL;

    if (out && strcmp(out, deb) == 0) {
        char *alt_name = axs_asprintf("%s_converted.deb", stem);
        char *alt = alt_name ? axs_path_join(dir, alt_name) : NULL;
        free(alt_name);
        free(out);
        out = alt;
    }
    free(name);
    free(new_stem);
    free(stem);
    free(ext);
    free(dir);
    return out;
}
