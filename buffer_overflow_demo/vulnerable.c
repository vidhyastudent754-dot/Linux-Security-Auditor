/*
 * vulnerable.c — EDUCATIONAL DEMONSTRATION ONLY
 * Illustrates a classic stack-based buffer overflow caused by using
 * an unbounded copy (strcpy) into a fixed-size stack buffer.
 *
 * DO NOT deploy this code. DO NOT run it outside an isolated VM/container.
 * See README.md in this folder for compile flags, explanation, and defenses.
 */

#include <stdio.h>
#include <string.h>

void greet(char *input) {
    char buffer[16];       // fixed-size stack buffer — the vulnerability
    strcpy(buffer, input); // no bounds check: input longer than 16 bytes
                            // overwrites adjacent stack memory (saved
                            // registers, return address, etc.)
    printf("Hello, %s!\n", buffer);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <name>\n", argv[0]);
        printf("Try passing a short name, then a very long one, and\n");
        printf("observe the difference (may crash with a long input).\n");
        return 1;
    }
    greet(argv[1]);
    return 0;
}
