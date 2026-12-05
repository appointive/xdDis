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

__attribute__((visibility("hidden"))) unsigned consume_stack(
    unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f,
    unsigned g, unsigned h, unsigned extra, const unsigned *payload,
    unsigned short narrow) {
    return (a + b + c + d + e + f + g + h) ^ extra ^ *payload ^ narrow;
}

__attribute__((visibility("hidden"))) unsigned long long mix_pair(
    unsigned salt, unsigned long long value, unsigned carry) {
    return (value ^ ((unsigned long long)salt << 32)) + carry;
}

__attribute__((visibility("hidden"))) unsigned long long mix_wide_slots(
    unsigned a, unsigned b, unsigned c, unsigned d, unsigned e, unsigned f,
    unsigned g, unsigned long long split, unsigned long long stacked, unsigned tag) {
    return split ^ stacked ^ (a + b + c + d + e + f + g + tag);
}

__attribute__((visibility("hidden"))) long long mix_signed_pair(long long value) {
    return value ^ 0x1234567887654321LL;
}
