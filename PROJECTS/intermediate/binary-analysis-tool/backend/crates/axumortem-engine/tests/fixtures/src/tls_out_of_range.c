// ©AngelaMos | 2026
// tls_out_of_range.c

#define BEYOND_THE_FILE 0x1000000

typedef unsigned long long address;

typedef struct {
    address start_of_raw_data;
    address end_of_raw_data;
    address address_of_index;
    address address_of_callbacks;
    unsigned int size_of_zero_fill;
    unsigned int characteristics;
} tls_directory;

__declspec(dllexport) const char marker[] = "cmd.exe /c whoami";

unsigned int _tls_index;

static const char tls_data[8] = "tlsdata";

const tls_directory _tls_used = {
    (address)tls_data,
    (address)tls_data + BEYOND_THE_FILE,
    (address)&_tls_index,
    0,
    0,
    0,
};

int DllMain(void *module, unsigned int reason, void *reserved) {
    return module != reserved || reason;
}
