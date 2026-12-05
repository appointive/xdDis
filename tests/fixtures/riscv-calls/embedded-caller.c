unsigned sum_embedded(unsigned, unsigned, unsigned, unsigned,
                      unsigned, unsigned, unsigned, unsigned);
unsigned long long merge_embedded(unsigned, unsigned, unsigned, unsigned, unsigned,
                                  unsigned long long, unsigned long long, unsigned);

unsigned call_embedded(unsigned seed, unsigned extra, unsigned mask) {
    return sum_embedded(seed, 11, 22, 33, 44, 55, extra + 7, mask ^ 0x1234) + 1;
}

unsigned long long call_embedded_pair(unsigned long long input, unsigned tag) {
    return merge_embedded(1, 2, 3, 4, 5, input, 0x876543219abcdef0ULL, tag) + 1;
}

unsigned long long forward_embedded_pair(unsigned a, unsigned b, unsigned c,
                                         unsigned d, unsigned e,
                                         unsigned long long split,
                                         unsigned long long stacked, unsigned tag) {
    return merge_embedded(a, b, c, d, e, split, stacked, tag);
}
