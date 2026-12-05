__attribute__((visibility("hidden"))) unsigned mix(unsigned value, unsigned salt);
__attribute__((visibility("hidden"))) char *advance(char *data, unsigned amount);
__attribute__((visibility("hidden"))) void store_byte(char *data, unsigned char byte);
__attribute__((visibility("hidden"))) int sum_variadic(int count, ...);
__attribute__((visibility("hidden"))) double blend(double left, double right);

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
