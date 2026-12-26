#include <stdio.h>
#include <stdlib.h>

int match(int n) {
    if (n == 5150) {
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    char *secret = "the_door_is_open";
    int n = 0;
    if (argc > 1) {
        n = atoi(argv[1]);
    }
    if (match(n)) {
        printf("unlocked: %s\n", secret);
    } else {
        printf("wrong number\n");
    }
    return 0;
}
