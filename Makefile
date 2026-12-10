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

# 桌面 App：与设置面板共用运行器/结果页，点击图标即可选包转换
APPLICATION_NAME = RootShift

RootShift_FILES = $(wildcard AxsRootShiftApp/Sources/*.m) \
                  AxsRootShiftPrefs/AxsRootShiftRunner.m \
                  AxsRootShiftPrefs/AxsRootShiftResultController.m \
                  AxsRootShiftPrefs/AxsRootShiftTask.m
RootShift_CFLAGS = -fobjc-arc -I./Sources -I./AxsRootShiftPrefs
RootShift_FRAMEWORKS = UIKit Foundation CoreFoundation UniformTypeIdentifiers
RootShift_INSTALL_PATH = /Applications
RootShift_CODESIGN_FLAGS = -S$(THEOS_PROJECT_DIR)/AxsRootShift.entitlements

include $(THEOS)/makefiles/application.mk

SUBPROJECTS += AxsRootShiftPrefs
include $(THEOS_MAKE_PATH)/aggregate.mk
