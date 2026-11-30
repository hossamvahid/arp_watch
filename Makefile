CC     ?= cc
CFLAGS ?= -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -O2

SRC := $(wildcard src/*.c)

arpwatch: $(SRC) $(wildcard src/*.h)
	$(CC) $(CFLAGS) -o $@ $(SRC)

clean:
	rm -f arpwatch

.PHONY: clean
