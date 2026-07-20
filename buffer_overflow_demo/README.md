# Buffer Overflow Demonstration

This folder is a **conceptual teaching aid** for the capstone report. It shows
how a classic stack buffer overflow happens and how modern compilers/OSes
defend against it. It is not exploit code — there's no payload, no shellcode,
no remote target. Build and run it only inside a disposable VM or container
you don't mind crashing.

## The vulnerability

`vulnerable.c` copies a command-line argument into a fixed 16-byte stack
buffer using `strcpy()`, which does not check the destination size. If the
input is longer than the buffer, the extra bytes overwrite whatever sits
next to `buffer` on the stack — other local variables, saved registers, and
eventually the function's saved return address. Historically, attackers
exploited this by crafting input whose overflow bytes redirected execution
to injected shellcode. Modern systems make that far harder (see below), but
the underlying bug — trusting input length without checking it — is still
one of the most common root causes of memory-corruption vulnerabilities
(CWE-121).

## Building it (isolated VM/container only)

To make the crash observable for teaching purposes, some default OS
protections need to be turned off at compile time. This is standard in
security coursework and is exactly why it must stay inside a disposable VM:

```bash
# Vulnerable build — protections intentionally disabled for demonstration
gcc -o vulnerable vulnerable.c -fno-stack-protector -z execstack -no-pie

# Safe build — no special flags needed, but protections left ON anyway
gcc -o safe safe.c -fstack-protector-strong -pie
```

Run both with a short and then a long argument:

```bash
./vulnerable Sagar          # fine
./vulnerable AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA   # likely segfaults

./safe Sagar
./safe AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA         # truncates safely
```

## Why the crash happens

`buffer` is 16 bytes. `strcpy` doesn't know that — it copies until it hits
a null terminator in the source string, regardless of destination size.
Once the input exceeds 16 bytes, the extra bytes land on adjacent stack
memory. Enough of that and you corrupt the saved return address, so when
`greet()` returns, the CPU jumps to garbage — hence the segfault.

## Modern defenses (all present by default on current Linux/GCC)

| Defense | What it does | Flag |
|---|---|---|
| **Stack canaries** | A random value placed before the return address; checked before returning. If corrupted, the program aborts instead of jumping to attacker-controlled memory. | `-fstack-protector-strong` (default in modern GCC/Ubuntu) |
| **ASLR** | Randomizes memory layout (stack, heap, libraries) each run, so an attacker can't reliably predict addresses. | OS-level, `/proc/sys/kernel/randomize_va_space` |
| **NX / DEP** | Marks the stack as non-executable, so even injected bytes can't be run as code. | `-z noexecstack` (default) |
| **PIE** | Compiles the binary as position-independent, extending ASLR to the code itself. | `-pie` (default in modern GCC) |
| **FORTIFY_SOURCE** | Replaces risky functions like `strcpy` with bounds-checked variants at compile time when possible. | `-D_FORTIFY_SOURCE=2` |
| **Safe coding practice** | Use `strncpy`/`snprintf`/bounded APIs and validate input length before copying — the only fix that addresses the root cause rather than just containing the blast radius. | N/A — this is what `safe.c` does |

## Key takeaway for the report

Compiler and OS mitigations (canaries, ASLR, NX, PIE) make classic stack
smashing much harder to exploit reliably, but they are damage control, not
a fix. The actual fix is `safe.c`'s approach: never trust the length of
input, and always use bounded copy functions.
