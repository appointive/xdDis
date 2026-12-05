extern int handle_a(int);
extern int handle_b(int);
extern int handle_c(int);
extern int handle_d(int);
extern int handle_e(int);
extern int handle_f(int);
extern int handle_g(int);
extern int handle_h(int);
extern int handle_i(int);
extern int handle_j(int);
extern int handle_k(int);
extern int handle_l(int);
extern int handle_m(int);
extern int handle_n(int);
extern int handle_o(int);
extern int handle_p(int);
extern int handle_q(int);
extern int handle_r(int);
extern int handle_s(int);
extern int handle_t(int);
extern int handle_u(int);
extern int handle_v(int);
extern int handle_w(int);
extern int handle_x(int);

int dispatch_event(int event, int value) {
    switch (event) {
    case 9:
    case 11:
        return handle_a(value);
    case 10:
        return handle_b(value);
    case 12:
        return handle_c(value);
    case 13:
        return handle_d(value);
    case 15:
        return handle_e(value);
    case 16:
        return handle_f(value);
    case 17:
        return handle_g(value);
    case 18:
        return handle_h(value);
    case 19:
        return handle_i(value);
    case 20:
        return handle_j(value);
    case 21:
        return handle_k(value);
    case 22:
        return handle_l(value);
    case 23:
        return handle_m(value);
    case 24:
        return handle_n(value);
    case 25:
        return handle_o(value);
    case 26:
        return handle_p(value);
    case 27:
        return handle_q(value);
    case 28:
        return handle_r(value);
    case 29:
        return handle_s(value);
    case 30:
        return handle_t(value);
    case 31:
        return handle_u(value);
    case 32:
        return handle_v(value);
    case 33:
        return handle_w(value);
    case 34:
        return handle_x(value);
    default:
        return -1;
    }
}
