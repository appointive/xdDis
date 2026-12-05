#define HANDLE(letter, result) int handle_##letter(int value) { return value * 3 + result; }

HANDLE(a, 1)
HANDLE(b, 2)
HANDLE(c, 3)
HANDLE(d, 4)
HANDLE(e, 5)
HANDLE(f, 6)
HANDLE(g, 7)
HANDLE(h, 8)
HANDLE(i, 9)
HANDLE(j, 10)
HANDLE(k, 11)
HANDLE(l, 12)
HANDLE(m, 13)
HANDLE(n, 14)
HANDLE(o, 15)
HANDLE(p, 16)
HANDLE(q, 17)
HANDLE(r, 18)
HANDLE(s, 19)
HANDLE(t, 20)
HANDLE(u, 21)
HANDLE(v, 22)
HANDLE(w, 23)
HANDLE(x, 24)

#ifdef _WIN32
extern int dispatch_event(int, int);
__declspec(dllexport) int (*const anchored_dispatch)(int, int) = dispatch_event;
#endif
