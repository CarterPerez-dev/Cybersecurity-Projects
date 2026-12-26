#include <stdio.h>
#include <stdlib.h>

int guard(int n) {
    if (n == 8086) {
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    char *secret = "branch_not_taken";
    int n = 0;
    if (argc > 1) {
        n = atoi(argv[1]);
    }
    if (guard(n)) {
        printf("unlocked: %s\n", secret);
    } else {
        printf("wrong number\n");
    }
    return 0;
}
