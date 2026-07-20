/*
 * safe.c — the same program, fixed.
 * Demonstrates two independent mitigations:
 *   1. Bounded copy (strncpy) so input can never write past the buffer.
 *   2. Explicit truncation + guaranteed null-termination.
 */

#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 16

void greet(const char *input) {
    char buffer[BUFFER_SIZE];

    // strncpy caps the copy at (BUFFER_SIZE - 1) bytes, leaving room
    // for the null terminator we add explicitly below.
    strncpy(buffer, input, BUFFER_SIZE - 1);
    buffer[BUFFER_SIZE - 1] = '\0';  // guarantee null-termination

    printf("Hello, %s!\n", buffer);

    if (strlen(input) >= BUFFER_SIZE) {
        printf("(Note: input was truncated to fit safely in the buffer.)\n");
    }
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <name>\n", argv[0]);
        return 1;
    }
    greet(argv[1]);
    return 0;
}
