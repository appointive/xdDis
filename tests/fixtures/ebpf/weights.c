#define SEC(name) __attribute__((section(name)))

volatile unsigned value SEC(".data.weights") = 17;
static volatile unsigned private_weights[3] SEC(".data.weights") = {2, 4, 8};
volatile unsigned blank SEC(".bss.sample");
extern unsigned external_weight;
extern unsigned external_average(unsigned);

__attribute__((noinline)) unsigned double_weight(unsigned n) {
    return n * 2;
}

static __attribute__((noinline)) unsigned add_one(unsigned n) {
    return n + 1;
}

unsigned SEC("sample/one") sample_one(unsigned n) {
    return double_weight(n) + add_one(n) + value + private_weights[2];
}

unsigned SEC("sample/two") sample_two(unsigned n) {
    return double_weight(n) + blank;
}

unsigned SEC("sample/external") sample_external(unsigned n) {
    return external_average(n) + external_weight;
}
