unsigned sum_embedded(unsigned a, unsigned b, unsigned c, unsigned d,
                      unsigned e, unsigned f, unsigned g, unsigned h) {
    return (a + b + c + d + e + f + g) ^ h;
}

unsigned long long merge_embedded(unsigned a, unsigned b, unsigned c,
                                  unsigned d, unsigned e, unsigned long long split,
                                  unsigned long long stacked, unsigned tag) {
    return split ^ stacked ^ (a + b + c + d + e + tag);
}
