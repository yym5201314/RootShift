#include "axs_rs.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <process.h>
#define axs_lstat stat
#else
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;
#define axs_lstat lstat
#endif

/* ---------- 缓冲 ---------- */

void axs_buf_init(axs_buf *b) {
    if (!b) return;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void axs_buf_free(axs_buf *b) {
    if (!b) return;
    free(b->data);
    b->data = NULL;
    b->len = b->cap = 0;
}

void axs_buf_reset(axs_buf *b) {
    if (!b) return;
    b->len = 0;
    if (b->data) b->data[0] = '\0';
}

static int axs_buf_reserve(axs_buf *b, size_t need) {
    if (b->len + need + 1 <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->len + need + 1) cap *= 2;
    char *p = realloc(b->data, cap);
    if (!p) return -1;
    b->data = p;
    b->cap = cap;
    return 0;
}

int axs_buf_append(axs_buf *b, const void *data, size_t len) {
    if (!b || !data) return -1;
    if (axs_buf_reserve(b, len) != 0) return -1;
    memcpy(b->data + b->len, data, len);
    b->len += len;
    b->data[b->len] = '\0';
    return 0;
}

int axs_buf_puts(axs_buf *b, const char *s) {
    if (!s) return 0;
    return axs_buf_append(b, s, strlen(s));
}

int axs_buf_printf(axs_buf *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list copy;
    va_copy(copy, ap);
    int need = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (need < 0) {
        va_end(ap);
        return -1;
    }
    if (axs_buf_reserve(b, (size_t)need) != 0) {
        va_end(ap);
        return -1;
    }
    vsnprintf(b->data + b->len, (size_t)need + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)need;
    return 0;
}

/* ---------- 字符串 ---------- */

char *axs_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n + 1);
    return p;
}

char *axs_asprintf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list copy;
    va_copy(copy, ap);
    int need = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (need < 0) {
        va_end(ap);
        return NULL;
    }
    char *out = malloc((size_t)need + 1);
    if (out) vsnprintf(out, (size_t)need + 1, fmt, ap);
    va_end(ap);
    return out;
}

int axs_str_ieq(const char *a, const char *b) {
    if (!a || !b) return a == b;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

int axs_str_istarts(const char *s, const char *prefix) {
    if (!s || !prefix) return 0;
    while (*prefix) {
        if (!*s) return 0;
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return 0;
        s++;
        prefix++;
    }
    return 1;
}

int axs_str_iends(const char *s, const char *suffix) {
    if (!s || !suffix) return 0;
    size_t ls = strlen(s), lf = strlen(suffix);
    if (lf > ls) return 0;
    return axs_str_ieq(s + ls - lf, suffix);
}

const char *axs_stristr(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return hay;
    size_t n = strlen(needle);
    for (; *hay; hay++) {
        if (strncmp(hay, needle, n) == 0) return hay;
    }
    return NULL;
}

char *axs_stristr_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return (char *)hay;
    size_t n = strlen(needle);
    size_t h = strlen(hay);
    if (n > h) return NULL;
    for (size_t i = 0; i + n <= h; i++) {
        size_t k = 0;
        while (k < n && tolower((unsigned char)hay[i + k]) == tolower((unsigned char)needle[k])) k++;
        if (k == n) return (char *)(hay + i);
    }
    return NULL;
}

void axs_strlower(char *s) {
    if (!s) return;
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

/* ---------- 路径 ---------- */

static int axs_mkdir_one(const char *path, unsigned mode) {
#ifdef _WIN32
    (void)mode;
    return _mkdir(path);
#else
    return mkdir(path, (mode_t)mode);
#endif
}

char *axs_path_join(const char *a, const char *b) {
    if (!a || !*a) return axs_strdup(b ? b : "");
    if (!b || !*b) return axs_strdup(a);
    size_t la = strlen(a);
    int slash = a[la - 1] == '/';
    return axs_asprintf("%s%s%s", a, slash ? "" : "/", b[0] == '/' ? b + 1 : b);
}

const char *axs_path_basename(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

char *axs_path_dirname(const char *path) {
    if (!path) return NULL;
    const char *slash = strrchr(path, '/');
    if (!slash) return axs_strdup(".");
    if (slash == path) return axs_strdup("/");
    size_t n = (size_t)(slash - path);
    char *out = malloc(n + 1);
    if (!out) return NULL;
    memcpy(out, path, n);
    out[n] = '\0';
    return out;
}

int axs_path_exists(const char *path) {
    struct stat st;
    return path && axs_lstat(path, &st) == 0;
}

int axs_path_is_dir(const char *path) {
    struct stat st;
    if (!path || stat(path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode);
}

int axs_mkdir_p(const char *path, unsigned mode) {
    if (!path || !*path) return -1;
    char *copy = axs_strdup(path);
    if (!copy) return -1;
    size_t n = strlen(copy);
    while (n > 1 && copy[n - 1] == '/') copy[--n] = '\0';

    for (char *p = copy + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (axs_mkdir_one(copy, mode) != 0 && errno != EEXIST) {
            free(copy);
            return -1;
        }
        *p = '/';
    }
    int rc = axs_mkdir_one(copy, mode);
    free(copy);
    if (rc != 0 && errno != EEXIST) return -1;
    return 0;
}

char *axs_mkdtemp(const char *prefix) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = getenv("TEMP");
    if (!tmp || !*tmp) tmp = getenv("TMP");
    if (!tmp || !*tmp) tmp = "/tmp";

    char *base = axs_path_join(tmp, prefix ? prefix : "rootshift-");
    if (!base) return NULL;
    size_t len = strlen(base);
    char *tpl = malloc(len + 8);
    if (!tpl) {
        free(base);
        return NULL;
    }
    memcpy(tpl, base, len);
    memcpy(tpl + len, "XXXXXX", 7);
    free(base);
#ifdef _WIN32
    if (_mktemp(tpl) == NULL) {
        free(tpl);
        return NULL;
    }
    if (axs_mkdir_p(tpl, 0700) != 0) {
        free(tpl);
        return NULL;
    }
#else
    if (mkdtemp(tpl) == NULL) {
        free(tpl);
        return NULL;
    }
#endif
    return tpl;
}

int axs_rm_rf(const char *path) {
    struct stat st;
    if (!path || axs_lstat(path, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return unlink(path) == 0 ? 0 : -1;

    DIR *dir = opendir(path);
    if (!dir) return -1;
    struct dirent *ent;
    int rc = 0;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char *child = axs_path_join(path, ent->d_name);
        if (!child) {
            rc = -1;
            continue;
        }
#ifdef _WIN32
        /* Windows 下目录属性是只读时需要先去掉 */
        struct stat cst;
        if (axs_lstat(child, &cst) == 0 && S_ISDIR(cst.st_mode)) {
            chmod(child, 0700);
        }
#endif
        if (axs_rm_rf(child) != 0) rc = -1;
        free(child);
    }
    closedir(dir);
    if (rmdir(path) != 0) rc = -1;
    return rc;
}

uint8_t *axs_read_file(const char *path, size_t *out_len) {
    if (out_len) *out_len = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long size = ftell(f);
    if (size < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    uint8_t *data = malloc((size_t)size + 1);
    if (!data) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(data, 1, (size_t)size, f);
    fclose(f);
    if (got != (size_t)size) {
        free(data);
        return NULL;
    }
    data[size] = 0;
    if (out_len) *out_len = (size_t)size;
    return data;
}

int axs_write_file(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t wrote = len ? fwrite(data, 1, len, f) : 0;
    int rc = (wrote == len) ? 0 : -1;
    if (fclose(f) != 0) rc = -1;
    return rc;
}

int axs_file_size(const char *path, size_t *out_size) {
    struct stat st;
    if (!path || stat(path, &st) != 0) return -1;
    if (out_size) *out_size = (size_t)st.st_size;
    return 0;
}

int axs_is_macho_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    uint8_t head[4] = {0};
    size_t got = fread(head, 1, 4, f);
    fclose(f);
    if (got < 4) return 0;
    uint32_t be = ((uint32_t)head[0] << 24) | ((uint32_t)head[1] << 16) |
                  ((uint32_t)head[2] << 8) | head[3];
    if (be == 0xCAFEBABE || be == 0xCAFEBABF) return 1;
    uint32_t le = ((uint32_t)head[3] << 24) | ((uint32_t)head[2] << 16) |
                  ((uint32_t)head[1] << 8) | head[0];
    return le == 0xFEEDFACF;
}

int axs_rename_path(const char *from, const char *to) {
    return rename(from, to);
}

int axs_list_dir(const char *path, char ***out_names, size_t *out_count) {
    *out_names = NULL;
    *out_count = 0;
    DIR *dir = opendir(path);
    if (!dir) return -1;
    size_t cap = 16, count = 0;
    char **names = malloc(cap * sizeof(char *));
    if (!names) {
        closedir(dir);
        return -1;
    }
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (count == cap) {
            cap *= 2;
            char **grown = realloc(names, cap * sizeof(char *));
            if (!grown) break;
            names = grown;
        }
        names[count] = axs_strdup(ent->d_name);
        if (names[count]) count++;
    }
    closedir(dir);
    *out_names = names;
    *out_count = count;
    return 0;
}

void axs_free_list(char **names, size_t count) {
    if (!names) return;
    for (size_t i = 0; i < count; i++) free(names[i]);
    free(names);
}

/* ---------- 子进程 ---------- */

int axs_spawn_capture(char *const argv[], const char *cwd, axs_buf *out, int *status) {
    if (out) axs_buf_reset(out);
#ifdef _WIN32
    (void)argv;
    (void)cwd;
    if (status) *status = -1;
    if (out) axs_buf_puts(out, "Windows 构建不支持子进程调用");
    return -1;
#else
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) return -1;

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, fds[0]);
    posix_spawn_file_actions_addclose(&actions, fds[1]);

    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(fds[1]);
    if (rc != 0) {
        close(fds[0]);
        if (status) *status = -1;
        return -1;
    }

    char chunk[4096];
    for (;;) {
        ssize_t got = read(fds[0], chunk, sizeof(chunk));
        if (got > 0) {
            if (out && out->len < 4 * 1024 * 1024) axs_buf_append(out, chunk, (size_t)got);
            continue;
        }
        if (got < 0 && errno == EINTR) continue;
        break;
    }
    close(fds[0]);

    int wait_status = 0;
    while (waitpid(pid, &wait_status, 0) == -1 && errno == EINTR) {
    }
    if (WIFEXITED(wait_status)) {
        if (status) *status = WEXITSTATUS(wait_status);
    } else if (WIFSIGNALED(wait_status)) {
        if (status) *status = 128 + WTERMSIG(wait_status);
    } else if (status) {
        *status = -1;
    }
    (void)cwd;
    return 0;
#endif
}

char *axs_find_tool(const char *name, const char *const *extra_dirs) {
    static const char *defaults[] = {
        "/var/jb/usr/bin", "/var/jb/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", NULL
    };
    const char *dirs[64];
    size_t n = 0;
    if (extra_dirs) {
        for (size_t i = 0; extra_dirs[i] && n < 48; i++) dirs[n++] = extra_dirs[i];
    }
    for (size_t i = 0; defaults[i] && n < 63; i++) dirs[n++] = defaults[i];
    dirs[n] = NULL;

    for (size_t i = 0; dirs[i]; i++) {
        char *path = axs_path_join(dirs[i], name);
        if (path && access(path, X_OK) == 0) return path;
        free(path);
    }
    return NULL;
}

/* ---------- 报告 ---------- */

void axs_report_init(axs_report *r) {
    memset(r, 0, sizeof(*r));
}

static void axs_report_grow_findings(axs_report *r) {
    if (r->nfindings < r->capfindings) return;
    size_t cap = r->capfindings ? r->capfindings * 2 : 32;
    axs_finding *items = realloc(r->findings, cap * sizeof(axs_finding));
    if (!items) return;
    r->findings = items;
    r->capfindings = cap;
}

void axs_report_add(axs_report *r, const char *level, const char *scope, const char *fmt, ...) {
    if (!r || !level) return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    if (fmt) {
        va_list copy;
        va_copy(copy, ap);
        int need = vsnprintf(NULL, 0, fmt, copy);
        va_end(copy);
        if (need >= 0) {
            msg = malloc((size_t)need + 1);
            if (msg) vsnprintf(msg, (size_t)need + 1, fmt, ap);
        }
    }
    va_end(ap);

    axs_report_grow_findings(r);
    if (r->nfindings < r->capfindings) {
        axs_finding *item = &r->findings[r->nfindings++];
        item->level = axs_strdup(level);
        item->scope = axs_strdup(scope ? scope : "-");
        item->msg = msg ? msg : axs_strdup("");
    } else {
        free(msg);
    }
    if (strcmp(level, "ERROR") == 0) r->has_error = 1;
}

void axs_report_info(axs_report *r, const char *scope, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    va_list copy;
    va_copy(copy, ap);
    int need = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (need >= 0) {
        msg = malloc((size_t)need + 1);
        if (msg) vsnprintf(msg, (size_t)need + 1, fmt, ap);
    }
    va_end(ap);
    axs_report_add(r, "INFO", scope, "%s", msg ? msg : "");
    free(msg);
}

void axs_report_warn(axs_report *r, const char *scope, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    va_list copy;
    va_copy(copy, ap);
    int need = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (need >= 0) {
        msg = malloc((size_t)need + 1);
        if (msg) vsnprintf(msg, (size_t)need + 1, fmt, ap);
    }
    va_end(ap);
    axs_report_add(r, "WARN", scope, "%s", msg ? msg : "");
    free(msg);
}

void axs_report_error(axs_report *r, const char *scope, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    va_list copy;
    va_copy(copy, ap);
    int need = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (need >= 0) {
        msg = malloc((size_t)need + 1);
        if (msg) vsnprintf(msg, (size_t)need + 1, fmt, ap);
    }
    va_end(ap);
    axs_report_add(r, "ERROR", scope, "%s", msg ? msg : "");
    free(msg);
}

void axs_report_patch(axs_report *r, const char *file, const char *arch,
                      const char *addr, const char *fmt, ...) {
    if (!r) return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    va_list copy;
    va_copy(copy, ap);
    int need = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (need >= 0) {
        msg = malloc((size_t)need + 1);
        if (msg) vsnprintf(msg, (size_t)need + 1, fmt, ap);
    }
    va_end(ap);

    if (r->npatches == r->cappatches) {
        size_t cap = r->cappatches ? r->cappatches * 2 : 32;
        axs_patch *grown = realloc(r->patches, cap * sizeof(axs_patch));
        if (!grown) {
            free(msg);
            return;
        }
        r->patches = grown;
        r->cappatches = cap;
    }
    axs_patch *item = &r->patches[r->npatches++];
    item->file = axs_strdup(file);
    item->arch = axs_strdup(arch ? arch : "-");
    item->addr = axs_strdup(addr ? addr : "-");
    item->what = msg ? msg : axs_strdup("");
}

void axs_report_path(axs_report *r, const char *arch, const char *path, const char *fmt, ...) {
    if (!r) return;
    va_list ap;
    va_start(ap, fmt);
    char *msg = NULL;
    va_list copy;
    va_copy(copy, ap);
    int need = vsnprintf(NULL, 0, fmt, copy);
    va_end(copy);
    if (need >= 0) {
        msg = malloc((size_t)need + 1);
        if (msg) vsnprintf(msg, (size_t)need + 1, fmt, ap);
    }
    va_end(ap);

    if (r->npaths == r->cappaths) {
        size_t cap = r->cappaths ? r->cappaths * 2 : 16;
        axs_path_item *grown = realloc(r->paths, cap * sizeof(axs_path_item));
        if (!grown) {
            free(msg);
            return;
        }
        r->paths = grown;
        r->cappaths = cap;
    }
    axs_path_item *item = &r->paths[r->npaths++];
    item->arch = axs_strdup(arch ? arch : "-");
    item->path = axs_strdup(path ? path : "");
    item->status = msg ? msg : axs_strdup("");
}

void axs_report_free(axs_report *r) {
    if (!r) return;
    for (size_t i = 0; i < r->nfindings; i++) {
        free(r->findings[i].level);
        free(r->findings[i].scope);
        free(r->findings[i].msg);
    }
    free(r->findings);
    for (size_t i = 0; i < r->npatches; i++) {
        free(r->patches[i].file);
        free(r->patches[i].arch);
        free(r->patches[i].addr);
        free(r->patches[i].what);
    }
    free(r->patches);
    for (size_t i = 0; i < r->npaths; i++) {
        free(r->paths[i].arch);
        free(r->paths[i].path);
        free(r->paths[i].status);
    }
    free(r->paths);
    memset(r, 0, sizeof(*r));
}
