// ©AngelaMos | 2026
// tls_callbacks.c

typedef unsigned long long address;
typedef void (*callback)(void *module, unsigned int reason, void *reserved);

typedef struct {
    address start_of_raw_data;
    address end_of_raw_data;
    address address_of_index;
    address address_of_callbacks;
    unsigned int size_of_zero_fill;
    unsigned int characteristics;
} tls_directory;

unsigned int _tls_index;
volatile unsigned int calls;

#ifdef WITH_CALLBACKS
static void first(void *module, unsigned int reason, void *reserved) {
    calls += module != reserved;
}

static void second(void *module, unsigned int reason, void *reserved) {
    calls += reason;
}

static const callback callbacks[] = {first, second, 0};
#else
static const callback callbacks[] = {0};
#endif

const tls_directory _tls_used = {
    0,
    0,
    (address)&_tls_index,
    (address)callbacks,
    0,
    0,
};

int DllMain(void *module, unsigned int reason, void *reserved) {
    return module != reserved || reason;
}
