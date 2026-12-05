__attribute__((visibility("hidden"))) unsigned mix(unsigned value, unsigned salt) {
    return (value ^ salt) | 0x80000000u;
}

__attribute__((visibility("hidden"))) char *advance(char *data, unsigned amount) {
    return data + amount;
}

__attribute__((visibility("hidden"))) void store_byte(char *data, unsigned char byte) {
    *data = byte;
}

__attribute__((visibility("hidden"))) int sum_variadic(int count, ...) {
    __builtin_va_list args;
    __builtin_va_start(args, count);
    int total = count;
    for (int i = 0; i < count; ++i)
        total += __builtin_va_arg(args, int);
    __builtin_va_end(args);
    return total;
}

__attribute__((visibility("hidden"))) double blend(double left, double right) {
    return left + right;
}
