/* C++'s allocators (the debugger's allocation tracking): a node by
 * operator new and a sized delete, 25 ints by operator new[] and
 * delete[], each shown to seen (a stop with the block in its first
 * argument) before it is deleted. */
#include <cstdio>

struct Node {
    long value;
    Node *next;
};

__attribute__((noipa)) void seen(const void *block) {
    __asm__ volatile("" ::"r"(block) : "memory");
}

int main() {
    Node *node = new Node{7, nullptr};
    int *numbers = new int[25];
    for (int i = 0; i < 25; i++)
        numbers[i] = i * i;
    seen(node);
    seen(numbers);
    long sum = node->value + numbers[24];
    delete node;
    delete[] numbers;
    std::printf("newdelete %ld\n", sum);
    return 0;
}
