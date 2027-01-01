THEOS ?= /opt/theos
LDID ?= ldid
TARGET := iphone:clang:latest:14.0
ARCHS := arm64

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME := KProbe
KProbe_FILES := main.m taskwalk.m \
    krw/krw.m krw/krw_api.m krw/hwx_layout.m krw/target_profile.m \
    krw/transport.m krw/libkrw_conformance.m \
    kaslr/kaslr_slide.c kaslr/leak.c \
    third_party/libgrabkernel2/src/appledb.m \
    third_party/libgrabkernel2/src/grabkernel.m \
    third_party/libgrabkernel2/src/utils.m \
    third_party/partial/src/partial.m
KProbe_RESOURCE_FILES := Info.plist
KProbe_RESOURCE_DIRS := resources
KProbe_FRAMEWORKS := UIKit Foundation IOKit
KProbe_CFLAGS := -fobjc-arc -O2 -Wall -Wno-unused-variable -Wno-unused-function \
    -Ikrw -Ikaslr -Ithird_party -Ithird_party/libgrabkernel2/include \
    -Ithird_party/partial/include
KProbe_LDFLAGS := -Wl,-platform_version,ios,14.0,14.0 -lz -lcompression
KProbe_CODESIGN_FLAGS := -Sentitlements.plist

include $(THEOS)/makefiles/application.mk

.PHONY: ipa
ipa: all
	mkdir -p .theos/ipa/Payload
	rm -rf .theos/ipa/Payload/KProbe.app
	cp -a .theos/obj/debug/KProbe.app .theos/ipa/Payload/
	$(LDID) -Sentitlements.plist .theos/ipa/Payload/KProbe.app/KProbe
	cd .theos/ipa && rm -f ../../KProbe.ipa && zip -qry ../../KProbe.ipa Payload
