#include "axs_rs_job.h"
#include "axs_rs_convert.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *axs_read_control_text(const char *dir) {
    char *ctrl = axs_path_join(dir, "DEBIAN");
    if (!ctrl) return NULL;
    char *path = axs_path_join(ctrl, "control");
    free(ctrl);
    if (!path) return NULL;
    size_t len = 0;
    uint8_t *data = axs_read_file(path, &len);
    free(path);
    return (char *)data;
}

int axs_job_scan(const char *deb, axs_report *rep) {
    char *tmp = axs_mkdtemp("rootshift-s-");
    if (!tmp) {
        axs_report_error(rep, "scan", "无法创建临时目录");
        return -1;
    }
    char *ctrl_comp = NULL, *data_comp = NULL;
    if (axs_deb_unpack(deb, tmp, rep, &ctrl_comp, &data_comp) != 0) {
        free(ctrl_comp);
        free(data_comp);
        axs_rm_rf(tmp);
        free(tmp);
        return -1;
    }
    free(ctrl_comp);
    free(data_comp);

    axs_deb_detect_layout(tmp, rep);
    int files = 0, need = 0;
    axs_scan_tree(tmp, rep, &files, &need);
    axs_report_info(rep, "scan", "Mach-O 文件 %d 个", files);

    char *ctrl = axs_read_control_text(tmp);
    if (ctrl) {
        char *cursor = ctrl;
        int arch_arm64e = 0;
        while (cursor) {
            char *nl = strchr(cursor, '\n');
            size_t len = nl ? (size_t)(nl - cursor) : strlen(cursor);
            if ((len > 13 && strncmp(cursor, "Architecture:", 13) == 0) ||
                (len > 8 && strncmp(cursor, "Depends:", 8) == 0) ||
                (len > 8 && strncmp(cursor, "Version:", 8) == 0)) {
                char *line = malloc(len + 1);
                if (line) {
                    memcpy(line, cursor, len);
                    line[len] = '\0';
                    char *trimmed = line;
                    while (*trimmed == ' ' || *trimmed == '\t') trimmed++;
                    axs_report_info(rep, "control", "%s", trimmed);
                    if (strncmp(trimmed, "Architecture:", 13) == 0 &&
                        strstr(trimmed, "arm64e")) {
                        arch_arm64e = 1;
                    }
                    free(line);
                }
            }
            cursor = nl ? nl + 1 : NULL;
        }
        free(ctrl);
        if (arch_arm64e) need = 1;
    }

    axs_report_info(rep, "结论", need ? "需要转换" : "已是无根版，无需转换");
    axs_rm_rf(tmp);
    free(tmp);
    return 0;
}

int axs_job_convert(const char *deb, const char *out, const axs_opts *opts,
                    axs_report *rep, char **out_path) {
    if (out_path) *out_path = NULL;
    axs_opts defaults = {0, 0, 0};
    if (!opts) opts = &defaults;

    char *tmp = axs_mkdtemp("rootshift-");
    if (!tmp) {
        axs_report_error(rep, "convert", "无法创建临时目录");
        return -1;
    }
    char *ctrl_comp = NULL, *data_comp = NULL;
    if (axs_deb_unpack(deb, tmp, rep, &ctrl_comp, &data_comp) != 0) {
        free(ctrl_comp);
        free(data_comp);
        axs_rm_rf(tmp);
        free(tmp);
        return -1;
    }

    int layout = axs_deb_detect_layout(tmp, rep);

    int files = 0, touched = 0;
    axs_convert_tree(tmp, tmp, rep, opts->dry_run, &files, &touched);
    axs_report_info(rep, "scan", "发现 %d 个 Mach-O 文件", files);
    axs_report_info(rep, "convert", "改写二进制 %d 个", touched);

    axs_fix_control(tmp, rep, opts->bump);
    if (opts->fix_scripts) {
        axs_fix_scripts(tmp, tmp, rep);
    }

    if (opts->dry_run) {
        axs_report_info(rep, "convert", "dry-run：未写出文件");
        free(ctrl_comp);
        free(data_comp);
        axs_rm_rf(tmp);
        free(tmp);
        return 0;
    }

    if (layout == 0) {
        if (axs_deb_move_into_rootless(tmp, rep) != 0) {
            axs_report_error(rep, "package", "数据树加 /var/jb 前缀失败，已中止打包");
            free(ctrl_comp);
            free(data_comp);
            axs_rm_rf(tmp);
            free(tmp);
            return -1;
        }
    }

    /* 先打到同目录的临时文件，成功后再覆盖目标，避免打包失败时丢掉原包 */
    char *part = axs_asprintf("%s.rootshift-part", out);
    if (!part) {
        free(ctrl_comp);
        free(data_comp);
        axs_rm_rf(tmp);
        free(tmp);
        return -1;
    }
    unlink(part);
    if (axs_deb_pack(tmp, part, data_comp, rep) != 0) {
        unlink(part);
        free(part);
        free(ctrl_comp);
        free(data_comp);
        axs_rm_rf(tmp);
        free(tmp);
        return -1;
    }
    if (rename(part, out) != 0) {
        unlink(out);
        if (rename(part, out) != 0) {
            axs_report_error(rep, "package", "无法写入输出文件：%s", out);
            unlink(part);
            free(part);
            free(ctrl_comp);
            free(data_comp);
            axs_rm_rf(tmp);
            free(tmp);
            return -1;
        }
    }
    free(part);
    axs_report_info(rep, "package", "输出：%s", axs_path_basename(out));

    /* 反向验收 */
    char *verify_tmp = axs_mkdtemp("rootshift-v-");
    if (verify_tmp) {
        char *vc = NULL, *vd = NULL;
        if (axs_deb_unpack(out, verify_tmp, rep, &vc, &vd) == 0) {
            int slices = 0;
            axs_verify_tree(verify_tmp, rep, &slices);
            if (!rep->has_error) {
                axs_report_info(rep, "verify", "全部 %d 个切片页哈希回验通过", slices);
            }
        }
        free(vc);
        free(vd);
        axs_rm_rf(verify_tmp);
        free(verify_tmp);
    }

    if (out_path) *out_path = axs_strdup(out);
    free(ctrl_comp);
    free(data_comp);
    axs_rm_rf(tmp);
    free(tmp);
    return 0;
}
