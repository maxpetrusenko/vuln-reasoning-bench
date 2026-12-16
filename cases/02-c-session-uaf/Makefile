CC ?= cc
TARGET ?= vulnerable
CFLAGS := -Wall -Wextra -fsanitize=address,undefined -g -O1 -std=c11 -I.
ifeq ($(STRICT),1)
ifneq ($(TARGET),candidate)
CFLAGS += -Werror
endif
endif
ifeq ($(shell uname -s),Darwin)
ifeq ($(origin DEVELOPER_DIR),undefined)
ifneq ($(wildcard /Applications/Xcode.app/Contents/Developer),)
export DEVELOPER_DIR := /Applications/Xcode.app/Contents/Developer
endif
endif
endif
ifneq ($(wildcard $(TARGET).c),)
ifeq ($(shell grep -qs pthread $(TARGET).c main.c 2>/dev/null && echo 1),1)
CFLAGS += -pthread
endif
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
