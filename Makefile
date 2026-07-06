obj-m := vwifi.o
obj-m += vwifi-phy.o

ccflags-y := -std=gnu99 -Wno-declaration-after-statement

MODE ?= standalone

ifeq ($(MODE),standalone)
    ccflags-y += -DCONFIG_VWIFI_STANDALONE
    $(info === Building vwifi in STANDALONE (Single-Node) mode ===)
else
    $(info === Building vwifi in VIRTIO (Cross-VM) mode ===)
endif

KDIR ?= /lib/modules/$(shell uname -r)/build

# VM kernel path — change this to the kernel you built for the VM.
# To build the guest module, use `make guest` with MODE=virtio, and override
# GUEST_KDIR and CROSS_COMPILE to point at your own VM kernel and toolchain.
GUEST_KDIR ?= /path/to/linux-kernel-for-VMs
CROSS_COMPILE ?= /path/to/buildroot/output/host/bin/x86_64-buildroot-linux-gnu-
ARCH ?= x86_64

GIT_HOOKS := .git/hooks/applied

TOOL_CFLAGS := $(shell pkg-config --cflags libnl-genl-3.0)
TOOL_LIBS   := $(shell pkg-config --libs libnl-genl-3.0)

all: kmod vwifi-tool

kmod:
	$(MAKE) -C $(KDIR) M=$(shell pwd) modules

host: vwifi-tool
	$(MAKE) -C $(KDIR) M=$(shell pwd) obj-m=vwifi-phy.o modules

guest:
	$(MAKE) -C $(GUEST_KDIR) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS_COMPILE) M=$(shell pwd) obj-m=vwifi.o modules

vwifi-tool: vwifi-tool.c
	$(CC) $(ccflags-y) $(TOOL_CFLAGS) -o $@ $< $(TOOL_LIBS)

clean:
	$(MAKE) -C $(KDIR) M=$(shell pwd) clean
	$(RM) vwifi-tool

check: all
	@scripts/verify.sh