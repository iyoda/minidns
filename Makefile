CC      = cc
CFLAGS  = -Wall -Wextra -pedantic -std=c11 -O2
TARGET  = minidns

all: $(TARGET)

$(TARGET): dns.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)

.PHONY: all clean
