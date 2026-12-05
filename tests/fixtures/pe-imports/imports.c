typedef unsigned long long size_type;
__declspec(dllimport) size_type strlen(const char *);
__declspec(dllimport) int memcmp(const void *, const void *, size_type);
__declspec(dllimport) void free(void *);
__declspec(dllimport) int puts(const char *);

__declspec(dllexport) size_type measure(const char *name) { return strlen(name); }
__declspec(dllexport) size_type measure_plus(const char *name) { return strlen(name) + 1; }
__declspec(dllexport) int compare_bytes(const void *a, const void *b, size_type len) {
    return memcmp(a, b, len);
}
__declspec(dllexport) void release_memory(void *ptr) { free(ptr); }
__declspec(dllexport) int print_message(const char *text) { return puts(text) + 1; }
int dll_entry(void *module, unsigned reason, void *reserved) { return 1; }
