include ../AxsRootShiftBuild.mk
include $(THEOS)/makefiles/common.mk

BUNDLE_NAME = AxsRootShiftPrefs
AxsRootShiftPrefs_FILES = $(wildcard *.m)
AxsRootShiftPrefs_CFLAGS = -fobjc-arc -I../Sources
AxsRootShiftPrefs_FRAMEWORKS = UIKit Foundation CoreFoundation UniformTypeIdentifiers
AxsRootShiftPrefs_PRIVATE_FRAMEWORKS = Preferences
AxsRootShiftPrefs_INSTALL_PATH = /Library/PreferenceBundles

include $(THEOS_MAKE_PATH)/bundle.mk
