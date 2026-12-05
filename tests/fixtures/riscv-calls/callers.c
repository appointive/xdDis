__attribute__((visibility("hidden"))) unsigned mix(unsigned value, unsigned salt);
__attribute__((visibility("hidden"))) char *advance(char *data, unsigned amount);
__attribute__((visibility("hidden"))) void store_byte(char *data, unsigned char byte);
__attribute__((visibility("hidden"))) int sum_variadic(int count, ...);
__attribute__((visibility("hidden"))) double blend(double left, double right);
__attribute__((visibility("hidden"))) unsigned consume_stack(
    unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned,
    unsigned, unsigned, const unsigned *, unsigned short);

unsigned call_mix(unsigned value, unsigned salt) {
    return mix(value, salt) + 3;
}

unsigned jump_mix(unsigned value, unsigned salt) {
    return mix(value, salt);
}

char *call_advance(char *data, unsigned amount) {
    return advance(data, amount) + 1;
}

void jump_store(char *data, unsigned char byte) {
    store_byte(data, byte);
}

int call_variadic(int value) {
    return sum_variadic(1, value) + 2;
}

double call_float(double value) {
    return blend(value, 1.5) + 1.0;
}

unsigned call_indirect(unsigned (*operation)(unsigned, unsigned), unsigned value, unsigned salt) {
    return operation(value, salt) + 1;
}

__SIZE_TYPE__ call_strlen(const char *text) {
    extern __SIZE_TYPE__ strlen(const char *);
    return strlen(text) + 1;
}

unsigned call_stack(unsigned value, const unsigned *payload) {
    return consume_stack(value, 1, 2, 3, 4, 5, 6, 7, 0x89abcdefu, payload,
                         (unsigned short)(value + 1)) + 3;
}

__attribute__((visibility("hidden"))) unsigned long long mix_pair(
    unsigned, unsigned long long, unsigned);
__attribute__((visibility("hidden"))) unsigned long long mix_wide_slots(
    unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned,
    unsigned long long, unsigned long long, unsigned);
__attribute__((visibility("hidden"))) long long mix_signed_pair(long long);

unsigned long long call_pair(unsigned salt, unsigned long long value, unsigned carry) {
    return mix_pair(salt, value, carry) + 1;
}

unsigned long long call_wide_slots(unsigned long long value, unsigned tag) {
    return mix_wide_slots(1, 2, 3, 4, 5, 6, 7, value, 0x8123456789abcdefULL, tag) ^ 0x10;
}

unsigned long long forward_wide_slots(unsigned a, unsigned b, unsigned c, unsigned d,
                                      unsigned e, unsigned f, unsigned g,
                                      unsigned long long split, unsigned long long stacked,
                                      unsigned tag) {
    return mix_wide_slots(a, b, c, d, e, f, g, split, stacked, tag);
}

long long call_signed_pair(long long value) {
    return mix_signed_pair(value) ^ 0x20;
}

unsigned long long constant_pair(void) {
    return 0x8123456789abcdefULL;
}
