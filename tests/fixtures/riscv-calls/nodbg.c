__attribute__((visibility("hidden"))) unsigned mix(unsigned value, unsigned salt);
__attribute__((visibility("hidden"))) unsigned consume_stack(
    unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned,
    unsigned, unsigned, const unsigned *, unsigned short);

// Compile this translation unit without debug information and sibling calls.
unsigned forward_mix(unsigned value, unsigned salt) {
    return mix(value, salt);
}

unsigned forward_stack(unsigned a, unsigned b, unsigned c, unsigned d,
                       unsigned e, unsigned f, unsigned g, unsigned h,
                       unsigned extra, const unsigned *payload,
                       unsigned short narrow) {
    return consume_stack(a, b, c, d, e, f, g, h, extra, payload, narrow);
}

__attribute__((visibility("hidden"))) unsigned long long mix_pair(
    unsigned, unsigned long long, unsigned);

unsigned long long forward_pair(unsigned salt, unsigned long long value, unsigned carry) {
    return mix_pair(salt, value, carry);
}
