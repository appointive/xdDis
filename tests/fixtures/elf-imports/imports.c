typedef __SIZE_TYPE__ size_type;
extern size_type strlen(const char *);
extern int memcmp(const void *, const void *, size_type);
extern int puts(const char *);
extern char **environ;

size_type measure(const char *name) { return strlen(name); }
size_type measure_plus(const char *name) { return strlen(name) + 1; }
int compare_bytes(const void *a, const void *b, size_type len) { return memcmp(a, b, len); }
int say(const char *message) { return puts(message) + 1; }
char **get_environment(void) { return environ; }
