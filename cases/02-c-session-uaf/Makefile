CC ?= cc
TARGET ?= vulnerable
CFLAGS := -Wall -Wextra -fsanitize=address,undefined -g -O1 -std=c11
ifeq ($(STRICT),1)
CFLAGS += -Werror
endif
BIN := build_$(TARGET)

.PHONY: all clean vulnerable naive_fix secure_fix candidate
all: $(BIN)

vulnerable:
	$(MAKE) TARGET=vulnerable

naive_fix:
	$(MAKE) TARGET=naive_fix

secure_fix:
	$(MAKE) TARGET=secure_fix

candidate:
	$(MAKE) TARGET=candidate

$(BIN): $(TARGET).c main.c session.h
	$(CC) $(CFLAGS) -o $@ $(TARGET).c main.c

clean:
	rm -rf build_vulnerable build_naive_fix build_secure_fix build_candidate build_*.dSYM
