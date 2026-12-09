CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -D_FORTIFY_SOURCE=2 -fPIE -fvisibility=hidden
LDFLAGS = -lcrypto -ldl -lz -lm -pie

all: icarus

icarus: icarus.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
	strip -s $@

debug: icarus.c
	$(CC) $(CFLAGS) -g -o icarus $< $(LDFLAGS)

clean:
	rm -f icarus

.PHONY: all debug clean
