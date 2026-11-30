/* The debugger's threads fixture: main starts a worker, which spins in
 * worker_spin (no system call: a step of it runs) until main sets go;
 * main, once the worker is in the loop, calls main_stop (a breakpoint
 * there stops the program with the worker spinning). Each thread's frames
 * and variables are its own: main_stop's seen is 7, worker_spin's rounds
 * 3. Built at -O0 with debug information. */
#include <pthread.h>
#include <stdio.h>

static volatile int ready, go;

__attribute__((noipa)) int worker_spin(int rounds) {
    int spins = 0;
    ready = 1;
    while (!go)
        spins += rounds;
    return spins;
}

static void *worker_main(void *arg) {
    int spins = worker_spin((int)(long)arg);
    return (void *)(long)spins;
}

__attribute__((noipa)) int main_stop(int seen) {
    return seen + 1;
}

int main(void) {
    pthread_t worker;
    if (pthread_create(&worker, NULL, worker_main, (void *)3L) != 0)
        return 1;
    while (!ready)
        ;
    int seen = main_stop(7);
    go = 1;
    void *spins;
    pthread_join(worker, &spins);
    printf("%d\n", seen);
    return 0;
}
