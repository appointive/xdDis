// A small versioned test import with the same signature as the libc symbol.
__SIZE_TYPE__ strlen(const char *text) {
    const char *end = text;
    while (*end)
        ++end;
    return end - text;
}
