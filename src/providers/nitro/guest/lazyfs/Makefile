CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -pthread
LDFLAGS ?= -ldl -pthread
OUT ?= sbx-lazyfs

.PHONY: all static clean

all: $(OUT)

$(OUT): sbx-lazyfs.c sbximg_format.h
	$(CC) $(CFLAGS) -s -o $@ sbx-lazyfs.c $(LDFLAGS)
	@size=$$(wc -c < $@); echo "sbx-lazyfs built: $$size bytes"; \
	if [ "$$size" -gt 460800 ]; then echo "ERROR: sbx-lazyfs exceeds 450 KiB limit ($$size)" >&2; exit 1; fi

static: sbx-lazyfs.c sbximg_format.h
	./build-static.sh $(OUT)

clean:
	rm -f sbx-lazyfs sbx-lazyfs.static $(OUT)
