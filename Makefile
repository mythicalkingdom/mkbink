# SPDX-License-Identifier: GPL-3.0-or-later
# Builds into ./build.  Needs Free Pascal (fpc) 3.x; no other libraries.
#
#   src/lib/   library units (bink*.pas)
#   src/app/   programs: mkbink (the mailer), testbink (small example)
#   docs/      the FTS specification texts
#   build/     compiler output
#
#   make                  build build/mkbink (and the small example build/testbink)
#   make install          install mkbink and its notes (as root, or into a staging
#                         directory with DESTDIR)
#   make uninstall        remove them again
#   make arm64            cross-compile build/arm64/mkbink for 64 bit ARM Linux (aarch64), see below
#
# Variables:  PREFIX=/usr/local  BINDIR=$(PREFIX)/bin
#             DOCDIR=$(PREFIX)/share/doc/mkbink  DESTDIR=  (staging directory)
#             MKMSG=../mk-fpc/src  the MKMsg units for attach style (see below)
#   e.g.  make && sudo make install
#         make install PREFIX=$HOME/.local
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
DOCDIR ?= $(PREFIX)/share/doc/mkbink
DESTDIR ?=
FPC    = fpc
FLAGS  = -FUbuild -FEbuild -Fusrc/lib -vewn
UNITS  = $(wildcard src/lib/*.pas)

# Attach (FrontDoor) style outbound needs the MKMsg units of the MK BBS
# (MKMsgFid and what it uses).  They are found in ../mk-fpc/src, or set
# MKMSG=dir; without them mkbink is built without that style.
MKMSG ?= ../mk-fpc/src
# the MKMsg units use the base units of the project mkrtl (a sibling, the git submodule here, or the one of mk-fpc)
MKRTL ?= $(firstword $(wildcard ../mkrtl mkrtl ../mk-fpc/mkrtl))
RTLFLAGS = -Fu$(MKRTL)/src -Fi$(MKRTL)/src
ifneq ($(wildcard $(MKMSG)/MKMsgFid.pas),)
FLAGS += -dMKMSG -Fu$(MKMSG) $(RTLFLAGS)
MKMSGSTAMP = build/mkmsg.stamp
else
UNITS := $(filter-out src/lib/binkattach.pas,$(UNITS))
endif

all: build/mkbink build/testbink

build:
	mkdir -p build

# the MKMsg units are compiled quietly (they are not ours)
build/mkmsg.stamp: build $(wildcard $(MKMSG)/MK*.pas)
	$(FPC) -FUbuild -FEbuild -Fu$(MKMSG) $(RTLFLAGS) -v0 $(MKMSG)/MKMsgFid.pas
	touch $@

build/mkbink: build $(MKMSGSTAMP) src/app/mkbink.pas $(UNITS)
	$(FPC) $(FLAGS) src/app/mkbink.pas

build/testbink: build src/app/testbink.pas $(UNITS)
	$(FPC) $(FLAGS) src/app/testbink.pas

# The mailer only: the MK BBS makefile (make install there) calls
# "make build/mkbink" here and installs the result itself.
install: build/mkbink
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(DOCDIR)
	install -m 755 build/mkbink $(DESTDIR)$(BINDIR)/mkbink
	install -m 644 NOTES.md $(DESTDIR)$(DOCDIR)/NOTES.md
	install -m 644 docs/*.txt $(DESTDIR)$(DOCDIR)/
	@echo "installed mkbink in $(DESTDIR)$(BINDIR), notes and the FTS texts in $(DESTDIR)$(DOCDIR)"

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/mkbink
	rm -rf $(DESTDIR)$(DOCDIR)
	@echo "removed mkbink and $(DESTDIR)$(DOCDIR)"

# Cross-compile for aarch64 Linux (Raspberry Pi, ARM servers) with the toolchain of mkrtl (tools/arm64-toolchain.sh): fpcupdeluxe's
# ppcrossa64 (FPCUP), the RTL and packages for aarch64 in A64 (made the first time any project's arm64 build runs, or: mkrtl/tools/arm64-fpc.sh -h), binutils-aarch64-linux-gnu and
# libc6-dev-arm64-cross.  The MKMsg units (attach style) also need HostReg (MKHOSTREG).  The result is only linked here, not run.
FPCUP     ?= $(HOME)/fpcupdeluxe
A64       ?= $(HOME)/.local/share/fpc-a64linux
MKHOSTREG ?= ../mkhostreg-fpc/src
PPCA64     = $(FPCUP)/fpc/bin/x86_64-linux/ppcrossa64
CROSSA64   = PPC_CONFIG_PATH=$(A64) $(PPCA64) -Tlinux -Paarch64 -O2 -XX -Xs -vewn -Fusrc/lib
ifneq ($(wildcard $(MKMSG)/MKMsgFid.pas),)
CROSSA64  += -dMKMSG -Fu$(MKMSG) $(RTLFLAGS) -Fu$(MKHOSTREG) -Fibuild/arm64-units
endif

arm64:
	@test -x $(PPCA64) || { echo "no cross compiler at $(PPCA64) (set FPCUP)"; exit 1; }
	@test -f $(A64)/fpc.cfg || { echo "no aarch64 RTL in $(A64): run mkrtl/tools/arm64-fpc.sh -h once (or set A64)"; exit 1; }
	@command -v aarch64-linux-gnu-ld >/dev/null || { echo "apt install binutils-aarch64-linux-gnu libc6-dev-arm64-cross"; exit 1; }
	rm -rf build/arm64 build/arm64-units
	mkdir -p build/arm64 build/arm64-units
	$(CROSSA64) -FUbuild/arm64-units -FEbuild/arm64 src/app/mkbink.pas
	@file build/arm64/mkbink 2>/dev/null || true

clean:
	rm -rf build

.PHONY: all install uninstall clean arm64
