THEOS ?= /opt/theos
SDK ?= $(THEOS)/sdks/iPhoneOS15.6.sdk
TC_BIN ?= $(THEOS)/toolchain/linux/iphone/bin
LDID ?= $(THEOS)/bin/ldid
CLANG ?= $(TC_BIN)/clang

CFLAGS := -target arm64-apple-ios15.6 -isysroot $(SDK) -O2 -pthread -Wall -Wextra

.PHONY: all baseline clean
all: trigger_v2
baseline: trigger_v2_baseline

trigger_v2: trigger_v2.c
	$(CLANG) $(CFLAGS) -o $@ $<
	$(LDID) -S $@

trigger_v2_baseline: trigger_v2.c
	$(CLANG) $(CFLAGS) -DMODE_SERIAL_BASELINE -o $@ $<
	$(LDID) -S $@

clean:
	rm -f trigger_v2 trigger_v2_baseline
