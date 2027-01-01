#include <stdio.h>
#include <stdlib.h>

int probe(int n) {
    if (n == 2600) {
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    char *secret = "hidden_in_rodata";
    int n = 0;
    if (argc > 1) {
        n = atoi(argv[1]);
    }
    if (probe(n)) {
        printf("unlocked: %s\n", secret);
    } else {
        printf("wrong number\n");
    }
    return 0;
}
