CROSS ?= i686-w64-mingw32-
CC := $(CROSS)gcc
OUT ?= build
PKG := $(OUT)/package
DDK ?= $(realpath $(dir $(shell $(CC) -print-file-name=libndis.a))/../include/ddk)
SOURCE_DATE_EPOCH ?= $(or $(shell git log -1 --format=%ct 2>/dev/null),0)
export SOURCE_DATE_EPOCH
CFLAGS := -std=gnu11 -Os -g -Wall -Wextra -Werror=implicit-function-declaration -Werror=incompatible-pointer-types -D_WIN32_WINNT=0x0500 -DWINVER=0x0500 -march=i586 -ffile-prefix-map=$(CURDIR)=.
RSNA := $(wildcard vendor/rsna/rsna_*.c)
USERFLAGS := -Wl,--subsystem,console:5.0,--major-os-version,5,--minor-os-version,0,--insert-timestamp -static-libgcc
FILES := $(addprefix $(PKG)/,wzc2kio.sys wzc2k.exe wzc2ksvc.exe wzc2ktray.exe wzc2k-setup.exe wzc2kio.inf LICENSE README.md)
.DEFAULT_GOAL := archive
.DELETE_ON_ERROR:
.PHONY: package archive test
package: $(FILES)
	python3 tools/check-images.py $(filter %.exe %.sys,$(FILES))
archive: $(OUT)/wzc2k-win2k-i386.zip
$(OUT)/wzc2k-win2k-i386.zip: $(FILES) tools/archive-package.py | package
	python3 tools/archive-package.py "$@" $(FILES)
$(PKG) $(OUT)/ddk:
	mkdir -p "$@"
$(OUT)/ddk/ndis.h: tools/mingw-ndis.py $(DDK)/ndis.h | $(OUT)/ddk
	python3 $< "$(DDK)" "$@"
$(OUT)/wzc2kio.debug.sys: src/protocol.c src/wire.h src/receive.h $(OUT)/ddk/ndis.h Makefile
	$(CC) $(CFLAGS) -DNDIS50 -D_X86_=1 -DNTDDI_VERSION=0x05000400 -DNTDDI_WINVISTA=NTDDI_VISTA -fms-extensions -isystem $(OUT)/ddk -isystem $(DDK) -ffreestanding -fno-builtin -mgeneral-regs-only -fno-stack-protector -nostdlib -Wl,--entry,_DriverEntry@8,--subsystem,native:5.0,--major-os-version,5,--minor-os-version,0,--wdmdriver,--enable-reloc-section,--insert-timestamp,-Map,$(OUT)/wzc2kio.map $< -lndis -lntoskrnl -lhal -lgcc -o $@
$(PKG)/wzc2kio.sys: $(OUT)/wzc2kio.debug.sys | $(PKG)
	$(CROSS)objcopy --strip-all "$<" "$@"
$(PKG)/wzc2k.exe: src/cli.c src/client.c src/client.h src/wire.h Makefile | $(PKG)
	$(CC) $(CFLAGS) $(USERFLAGS) -municode -s src/cli.c src/client.c -ladvapi32 -o $@
$(OUT)/tray.o: packaging/tray.rc src/trayres.h $(wildcard packaging/icons/*.ico) | $(PKG)
	$(CROSS)windres --codepage=65001 -Isrc -Ipackaging/icons -i $< -o $@
$(PKG)/wzc2ktray.exe: src/tray.c src/client.c src/client.h src/access.h src/wire.h src/trayres.h $(OUT)/tray.o Makefile | $(PKG)
	$(CC) $(CFLAGS) $(subst console:5.0,windows:5.0,$(USERFLAGS)) -municode -s src/tray.c src/client.c $(OUT)/tray.o -lcomctl32 -lshell32 -luser32 -ladvapi32 -o $@
$(PKG)/wzc2ksvc.exe: src/service.c src/station.c src/station.h src/wire.h $(RSNA) $(wildcard vendor/rsna/*.h) Makefile | $(PKG)
	$(CC) $(CFLAGS) $(USERFLAGS) -DRSNA_USE_STDINT -Ivendor/rsna -s src/service.c src/station.c $(RSNA) -liphlpapi -lcrypt32 -ladvapi32 -o $@
$(PKG)/wzc2k-setup.exe: src/setup.c Makefile | $(PKG)
	$(CC) $(CFLAGS) $(USERFLAGS) -municode -s $< -lole32 -luuid -lsetupapi -ladvapi32 -luser32 -o $@
$(PKG)/wzc2kio.inf: packaging/wzc2kio.inf | $(PKG)
	sed 's/$$/\r/' "$<" > "$@"
$(PKG)/%: % | $(PKG)
	cp "$<" "$@"
test: | $(PKG)
	$(HOSTCC) -std=c99 -O2 -Wall -Wextra tests/receive.c -o $(OUT)/test-receive
	$(OUT)/test-receive
	$(HOSTCC) -std=c99 -D_RSNA_HOST_TEST $(RSNA) vendor/rsna/test_rsna.c -o $(OUT)/test-rsna
	$(OUT)/test-rsna
HOSTCC ?= cc

.PHONY: FORCE
$(OUT)/epoch: FORCE | $(PKG)
	@echo "$(SOURCE_DATE_EPOCH)" | cmp -s - "$@" || echo "$(SOURCE_DATE_EPOCH)" > "$@"
$(OUT)/wzc2kio.debug.sys $(filter %.exe,$(FILES)): $(OUT)/epoch

WINE ?= wine64
TESTCC ?= x86_64-w64-mingw32-gcc
.PHONY: test-service
test-service: | $(PKG)
	$(TESTCC) -std=gnu11 -O2 -Wall -Wextra -DRSNA_USE_STDINT -Ivendor/rsna tests/station-replay.c $(RSNA) -liphlpapi -lcrypt32 -ladvapi32 -o $(OUT)/test-service.exe
	WINEDEBUG=-all $(WINE) $(OUT)/test-service.exe

.PHONY: test-pipe
test-pipe: | $(PKG)
	$(TESTCC) -std=gnu11 -O2 -Wall -Wextra tests/pipe.c -ladvapi32 -o $(OUT)/test-pipe.exe
	WINEDEBUG=-all $(WINE) $(OUT)/test-pipe.exe

.PHONY: test-tray
test-tray: $(OUT)/test-tray.exe
	WINEDEBUG=-all $(WINE) $< en
	WINEDEBUG=-all $(WINE) $< it

$(OUT)/test-tray.exe: tests/tray.c src/tray.c src/trayres.h src/wire.h src/access.h src/client.h $(OUT)/tray.o | $(PKG)
	$(CC) $(CFLAGS) tests/tray.c $(OUT)/tray.o -lcomctl32 -lshell32 -luser32 -ladvapi32 -o $@

# Read-only diagnostic for Windows 10/11, built separately from the Windows 2000 package.
$(OUT)/wlan-permissions.exe: tools/wlan-permissions.c | $(PKG)
	$(CC) -std=c99 -Os -Wall -Wextra -s $< -lwlanapi -o $@
