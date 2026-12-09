DEBUG = 0
FINALPACKAGE = 1

ARCHS = arm64 arm64e

# RootShift 不注入任何进程：只构建 PreferenceBundle，并随包附带 r2r Python 引擎。
include AxsRootShiftBuild.mk
include $(THEOS)/makefiles/common.mk

SUBPROJECTS += AxsRootShiftPrefs
include $(THEOS_MAKE_PATH)/aggregate.mk
