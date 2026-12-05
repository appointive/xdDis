__attribute__((visibility("hidden"))) unsigned mix(unsigned value, unsigned salt);

// Compile this translation unit without debug information and sibling calls.
unsigned forward_mix(unsigned value, unsigned salt) {
    return mix(value, salt);
}
