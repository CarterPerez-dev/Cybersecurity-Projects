// ©AngelaMos | 2026
// macho_imports.c

#define SCRATCH_SIZE 0x800

extern int connect(int fd, const void *address, unsigned int length);
extern void *dlopen(const char *path, int mode);
extern void *dlsym(void *handle, const char *symbol);
extern int inet_pton(int family, const char *text, void *address);
extern int ptrace(int request, int pid, char *address, int data);
extern int puts(const char *text);
extern int socket(int domain, int type, int protocol);

static char scratch[SCRATCH_SIZE];

__attribute__((weak, noinline)) int replaceable(int value) {
    return value * 3;
}

int main(int argc, char **argv) {
    void *library = dlopen(argv[argc - 1], 1);
    int (*entry)(int) = (int (*)(int))dlsym(library, "analyze_me");
    int fd = socket(2, 1, 0);

    inet_pton(2, "192.0.2.1", scratch + 4);
    if (connect(fd, scratch, 16) == 0) {
        puts("connected");
    }
    return ptrace(0, argc, scratch, 0) + entry(replaceable(fd));
}
