KDIR ?= /lib/modules/$(shell uname -r)/build
MDIR := $(realpath $(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
ODIR := $(MDIR)
KERNEL_RELEASE := $(shell cat $(KDIR)/include/config/kernel.release 2>/dev/null)
KERNEL_HAS_MO := $(shell echo "$(KERNEL_RELEASE)" | \
	awk -F. '{print ($$1 > 6 || ($$1 == 6 && $$2 >= 13))}')

ifeq ($(KERNEL_HAS_MO),1)
KBUILD_ARGS := M=$(MDIR) MO=$(ODIR)
else
KBUILD_ARGS := M=$(ODIR) src=$(MDIR)
endif

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) $(KBUILD_ARGS) modules -j$(shell nproc)

clean:
	$(MAKE) -C $(KDIR) $(KBUILD_ARGS) clean
