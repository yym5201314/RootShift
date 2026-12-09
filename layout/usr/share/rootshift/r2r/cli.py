"""命令行入口。"""

import argparse
import os
import sys

from . import job


def _print_report(rep, title):
    print(title)
    print("=" * 62)
    for f in rep.findings:
        tag = {"INFO": "  ", "WARN": " !", "ERROR": " x"}.get(f.level, "  ")
        print("%s %-10s %s" % (tag, f.scope, f.msg))
    if rep.patches:
        print("-" * 62)
        print("改动明细（%d 处）" % len(rep.patches))
        for f, arch, addr, what in rep.patches:
            print("  %s [%s] %s  %s" % (f, arch, addr, what))
    if rep.paths:
        print("-" * 62)
        print("路径分类（%d 条）" % len(rep.paths))
        for f, arch, p, st in rep.paths:
            print("  [%s] %-34s %s" % (arch, p, st))
    print("=" * 62)


def cmd_scan(args):
    rep = job.run_scan(args.deb)
    _print_report(rep, "扫描结果：%s" % os.path.basename(args.deb))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(rep.text())
        print("报告已写入 %s" % args.report)
    return 0 if not rep.has_error else 2


def cmd_convert(args):
    out = args.output or os.path.splitext(args.deb)[0] + "_rootless.deb"
    rep, path = job.run_convert(args.deb, out, bump=args.bump, dry=args.dry_run,
                                scripts=args.fix_scripts)
    _print_report(rep, "转换结果：%s" % os.path.basename(args.deb))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(rep.text())
        print("报告已写入 %s" % args.report)
    if path:
        print("成品：%s（%d 字节）" % (path, os.path.getsize(path)))
    if rep.has_error:
        print("注意：存在 ERROR 级问题，成品可能需要人工复核")
        return 2
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="r2r",
        description="iOS 插件 deb 隐根(roothide)转无根(rootless)转换器",
    )
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="只检测，不改文件")
    s.add_argument("deb")
    s.add_argument("--report", help="把结果另存为文本")

    c = sub.add_parser("convert", help="执行转换并输出新 deb")
    c.add_argument("deb")
    c.add_argument("-o", "--output", help="输出路径")
    c.add_argument("--bump", action="store_true", help="版本号末尾 -N 自增")
    c.add_argument("--dry-run", action="store_true", help="只演练，不落盘")
    c.add_argument("--fix-scripts", action="store_true",
                   help="同时给安装脚本(postinst 等)里的路径加 /var/jb")
    c.add_argument("--report", help="把结果另存为文本")
    return p


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args)
    if args.cmd == "convert":
        return cmd_convert(args)
    parser.print_help()
    return 1
