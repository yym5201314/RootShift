/* RootShift 命令行入口：
 *   rootshift scan <包.deb>
 *   rootshift convert <包.deb> [-o 输出.deb] [--bump] [--fix-scripts] [--dry-run]
 */
#include "axs_rs.h"
#include "axs_rs_deb.h"
#include "axs_rs_job.h"

#include <stdlib.h>
#include <string.h>

static void axs_print_report(axs_report *rep, const char *title) {
    printf("%s\n", title);
    for (int i = 0; i < 62; i++) putchar('=');
    putchar('\n');
    for (size_t i = 0; i < rep->nfindings; i++) {
        const axs_finding *f = &rep->findings[i];
        const char *tag = "  ";
        if (strcmp(f->level, "WARN") == 0) tag = " !";
        else if (strcmp(f->level, "ERROR") == 0) tag = " x";
        printf("%s %-10s %s\n", tag, f->scope, f->msg);
    }
    if (rep->npatches) {
        for (int i = 0; i < 62; i++) putchar('-');
        putchar('\n');
        printf("改动明细（%d 处）\n", (int)rep->npatches);
        for (size_t i = 0; i < rep->npatches; i++) {
            const axs_patch *p = &rep->patches[i];
            printf("  %s [%s] %s  %s\n", p->file, p->arch, p->addr, p->what);
        }
    }
    if (rep->npaths) {
        for (int i = 0; i < 62; i++) putchar('-');
        putchar('\n');
        printf("路径分类（%d 条）\n", (int)rep->npaths);
        for (size_t i = 0; i < rep->npaths; i++) {
            const axs_path_item *p = &rep->paths[i];
            printf("  [%s] %-34s %s\n", p->arch, p->path, p->status);
        }
    }
    for (int i = 0; i < 62; i++) putchar('=');
    putchar('\n');
}

static int axs_write_report(const char *path, axs_report *rep) {
    axs_buf text;
    axs_buf_init(&text);
    for (size_t i = 0; i < rep->nfindings; i++) {
        const axs_finding *f = &rep->findings[i];
        axs_buf_printf(&text, "[%s] %s: %s\n", f->level, f->scope, f->msg);
    }
    int rc = axs_write_file(path, text.data ? text.data : "", text.len);
    axs_buf_free(&text);
    return rc;
}

static void axs_usage(void) {
    printf("用法：\n");
    printf("  rootshift scan <包.deb> [--report 报告.txt]\n");
    printf("  rootshift convert <包.deb> [-o 输出.deb] [--bump] [--fix-scripts] [--dry-run]\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        axs_usage();
        return 1;
    }
    const char *cmd = argv[1];
    const char *deb = NULL;
    const char *out = NULL;
    const char *report_path = NULL;
    axs_opts opts;
    memset(&opts, 0, sizeof(opts));

    for (int i = 2; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-o") == 0 || strcmp(arg, "--output") == 0) {
            if (i + 1 < argc) out = argv[++i];
        } else if (strcmp(arg, "--report") == 0) {
            if (i + 1 < argc) report_path = argv[++i];
        } else if (strcmp(arg, "--bump") == 0) {
            opts.bump = 1;
        } else if (strcmp(arg, "--fix-scripts") == 0) {
            opts.fix_scripts = 1;
        } else if (strcmp(arg, "--dry-run") == 0) {
            opts.dry_run = 1;
        } else if (!deb) {
            deb = arg;
        }
    }

    if (!deb) {
        axs_usage();
        return 1;
    }
    if (!axs_path_exists(deb)) {
        printf("找不到文件：%s\n", deb);
        return 1;
    }

    int rc = 1;
    if (strcmp(cmd, "scan") == 0) {
        axs_report rep;
        axs_report_init(&rep);
        int scan_rc = axs_job_scan(deb, &rep);
        axs_buf title;
        axs_buf_init(&title);
        axs_buf_printf(&title, "扫描结果：%s", axs_path_basename(deb));
        axs_print_report(&rep, title.data ? title.data : "扫描结果");
        axs_buf_free(&title);
        if (report_path) {
            axs_write_report(report_path, &rep);
            printf("报告已写入 %s\n", report_path);
        }
        rc = scan_rc != 0 ? 1 : (rep.has_error ? 2 : 0);
        axs_report_free(&rep);
    } else if (strcmp(cmd, "convert") == 0) {
        char *target = out ? axs_strdup(out) : axs_default_output_path(deb);
        if (!target) {
            printf("无法生成输出路径\n");
            return 1;
        }
        axs_report rep;
        axs_report_init(&rep);
        char *final_path = NULL;
        int job_rc = axs_job_convert(deb, target, &opts, &rep, &final_path);

        axs_buf title;
        axs_buf_init(&title);
        axs_buf_printf(&title, "转换结果：%s", axs_path_basename(deb));
        axs_print_report(&rep, title.data ? title.data : "转换结果");
        axs_buf_free(&title);

        if (report_path) {
            axs_write_report(report_path, &rep);
            printf("报告已写入 %s\n", report_path);
        }
        if (job_rc == 0 && final_path) {
            size_t size = 0;
            axs_file_size(final_path, &size);
            printf("成品：%s（%d 字节）\n", final_path, (int)size);
        }
        if (job_rc != 0) {
            rc = 1;
        } else if (rep.has_error) {
            printf("注意：存在 ERROR 级问题，成品可能需要人工复核\n");
            rc = 2;
        } else {
            rc = 0;
        }
        free(final_path);
        free(target);
        axs_report_free(&rep);
    } else {
        axs_usage();
        rc = 1;
    }
    return rc;
}
