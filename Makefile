# Makefile для RC5 CLI утилиты
# Для использования с MinGW GCC на Windows

CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c99
TARGET = rc5.exe
SOURCE = rc5_cli.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SOURCE)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCE)

clean:
	rm -f $(TARGET)

