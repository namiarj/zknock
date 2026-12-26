PROG = zknock

ZKCMP ?= ../zkcmp

PREFIX ?= /usr/local
BINDIR = $(PREFIX)/bin


EXTRA_LIBS ?=

CFLAGS += -O2 -Wall -Wextra -Wpedantic -I$(ZKCMP)/src
LDLIBS += -lcrypto $(EXTRA_LIBS)

all: $(PROG)

$(PROG): src/zknock.o src/schnorr.o
	$(CC) $(LDFLAGS) -o $@ src/zknock.o src/schnorr.o $(LDLIBS)

src/zknock.o: src/zknock.c $(ZKCMP)/src/zkcmp.h
	$(CC) $(CFLAGS) -c -o $@ src/zknock.c

src/schnorr.o: $(ZKCMP)/src/schnorr.c $(ZKCMP)/src/zkcmp.h
	$(CC) $(CFLAGS) -c -o $@ $(ZKCMP)/src/schnorr.c

install: $(PROG)
	install -d $(DESTDIR)$(BINDIR)
	install -m 555 $(PROG) $(DESTDIR)$(BINDIR)/$(PROG)

clean:
	rm -f $(PROG) *.o

.PHONY: all install clean
