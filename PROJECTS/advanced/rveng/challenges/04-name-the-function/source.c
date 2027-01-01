#include <stdio.h>
#include <stdlib.h>

int judge(int n) {
    if (n == 2049) {
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    char *secret = "names_are_a_gift";
    int n = 0;
    if (argc > 1) {
        n = atoi(argv[1]);
    }
    if (judge(n)) {
        printf("unlocked: %s\n", secret);
    } else {
        printf("wrong number\n");
    }
    return 0;
}
