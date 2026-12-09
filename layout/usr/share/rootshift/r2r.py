#!/usr/bin/env python3
"""r2r — iOS 插件 deb 隐根(roothide) 转 无根(rootless) 转换器

用法：
    python3 r2r.py scan    <输入.deb>
    python3 r2r.py convert <输入.deb> [-o 输出.deb] [--bump] [--dry-run]

只用标准库，Python 3.6+。
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from r2r.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
