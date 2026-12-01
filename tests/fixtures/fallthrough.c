/* A switch case that falls through into the next: the value case 0
   adds to `a` reaches case 1, whose direct dispatch passes `a` as it
   came. */

volatile unsigned shared;

unsigned dispatch(unsigned x, unsigned a) {
    switch (x) {
    case 0:
        a += shared;
        /* fall through */
    case 1:
        shared += a;
        return a;
    case 2:
        shared *= 2;
        break;
    case 3:
        shared *= 3;
        break;
    case 4:
        shared *= 4;
        break;
    case 5:
        shared *= 5;
        break;
    }
    return 42;
}
