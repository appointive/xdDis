extern int puts(const char *);

static __attribute__((noinline)) int print_message(const char *message) {
    return puts(message) + 1;
}

int main(int argc, char **argv) {
    return print_message(argv[argc > 1]);
}
