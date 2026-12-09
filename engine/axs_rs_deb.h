/* deb 层：dpkg-deb 解包/重打包 + control/脚本修正 + 数据树加 var/jb */
#ifndef AXS_RS_DEB_H
#define AXS_RS_DEB_H

#include "axs_rs.h"

typedef struct {
    int bump;
    int fix_scripts;
    int dry_run;
} axs_opts;

/* 解包到 dest：dest/DEBIAN 为 control，其余为数据树。comp_* 返回原包压缩格式 */
int axs_deb_unpack(const char *deb, const char *dest, axs_report *rep,
                   char **ctrl_comp, char **data_comp);

/* 只读 ar 头，判断原包的 control/data 压缩格式 */
int axs_deb_compression(const char *deb, char **ctrl_comp, char **data_comp);

/* 判断数据树布局：1=已是 rootless(var/jb)，0=隐根布局，-1=失败 */
int axs_deb_detect_layout(const char *dir, axs_report *rep);

/* 把隐根布局的数据树整体挪进 dir/var/jb */
int axs_deb_move_into_rootless(const char *dir, axs_report *rep);

/* 重新打包 */
int axs_deb_pack(const char *dir, const char *out, const char *data_comp, axs_report *rep);

/* control 修正：Architecture / Depends / Version(--bump) */
void axs_fix_control(const char *dir, axs_report *rep, int bump);

/* 安装脚本里的绝对路径加 /var/jb */
void axs_fix_scripts(const char *dir, const char *tree_root, axs_report *rep);

/* pkg_1.0_iphoneos-arm64e.deb -> pkg_1.0_iphoneos-arm64.deb */
char *axs_default_output_path(const char *deb);

#endif
