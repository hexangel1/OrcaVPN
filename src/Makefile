# ======================================================================= #
# This is free and unencumbered software released into the public domain. #
#                    Written by hexangel in 2024-2026.                    #
# ======================================================================= #
BINARY  = orcavpn
SOURCES = main.c vpnserver.c vpnclient.c eventloop.c sigevent.c network.c \
	ipproto.c tunnel.c logger.c helper.c configparser.c bytetrie.c
HEADERS = $(filter-out main.h, $(SOURCES:.c=.h))
OBJECTS = $(SOURCES:.c=.o)

LIBDEPEND = encrypt/libencrypt.a
LOCALLIBS = -lencrypt -Lencrypt
LDLIBS = $(LOCALLIBS) #-lrt glibc<2.17
INCDIRS = -I encrypt
STATIC = -static
CFLAGS = -Wall -Wextra -ansi -pedantic -O2 -g
CC = gcc
#CC = musl-gcc -D BUILD_MUSL
CTAGS = ctags

$(BINARY): $(OBJECTS) $(LIBDEPEND)
	$(CC) $(CFLAGS) $(STATIC) -o $@ $(OBJECTS) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) $(INCDIRS) -c -o $@ $<

encrypt/libencrypt.a:
	cd encrypt && $(MAKE)

deps.mk: $(SOURCES) Makefile
	$(CC) -MM $(SOURCES) $(INCDIRS) > $@

tags: $(SOURCES) $(HEADERS)
	$(CTAGS) $(SOURCES) $(HEADERS) encrypt/*

clean:
	rm -f $(BINARY) *.o *.a *.bin deps.mk tags
	cd encrypt && $(MAKE) clean

ifneq (clean, $(MAKECMDGOALS))
ifneq (tags, $(MAKECMDGOALS))
-include deps.mk
endif
endif
