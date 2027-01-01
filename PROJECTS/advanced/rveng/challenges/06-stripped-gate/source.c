#include <stdio.h>
#include <stdlib.h>

int vault(int n) {
    if (n == 4242) {
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    char *secret = "seen_in_the_dark";
    int n = 0;
    if (argc > 1) {
        n = atoi(argv[1]);
    }
    if (vault(n)) {
        printf("unlocked: %s\n", secret);
    } else {
        printf("wrong number\n");
    }
    return 0;
}
