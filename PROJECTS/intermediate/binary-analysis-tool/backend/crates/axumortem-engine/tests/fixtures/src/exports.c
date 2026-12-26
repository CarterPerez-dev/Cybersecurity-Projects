// ©AngelaMos | 2026
// exports.c

__declspec(dllexport) int add_numbers(int left, int right) {
    return left + right;
}

__declspec(dllexport) int mul_numbers(int left, int right) {
    return left * right;
}

int DllMain(void *module, unsigned int reason, void *reserved) {
    return module != reserved || reason;
}
