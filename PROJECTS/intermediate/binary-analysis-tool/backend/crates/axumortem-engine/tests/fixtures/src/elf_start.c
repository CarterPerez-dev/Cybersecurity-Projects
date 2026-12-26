// ©AngelaMos | 2026
// elf_start.c

volatile int rounds;

void _start(void) {
    for (;;) {
        rounds++;
    }
}
