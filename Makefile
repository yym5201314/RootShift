DEBUG = 0
FINALPACKAGE = 1

ARCHS = arm64 arm64e

# RootShift 不注入任何进程：PreferenceBundle + 原生转换工具（不依赖 Python）。
include AxsRootShiftBuild.mk
include $(THEOS)/makefiles/common.mk

# 原生引擎：dpkg-deb 解包/重打包 + Mach-O 路径改写与重签
TOOL_NAME = rootshift
rootshift_FILES = $(wildcard engine/*.c)
rootshift_CFLAGS = -Iengine -fno-common
rootshift_INSTALL_PATH = /usr/bin

include $(THEOS)/makefiles/tool.mk

SUBPROJECTS += AxsRootShiftPrefs
include $(THEOS_MAKE_PATH)/aggregate.mk
