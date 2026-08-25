#include "memory.h"

#include <windows.h>
#include <stdbool.h>
#include <stdio.h>

typedef int (*protected_function)();

int main() {
    void* protected_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    if (!protected_page) {
        return 1;
    }

    unsigned char shellcode[] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
    __memcpy(protected_page, shellcode, sizeof(shellcode));

    printf("starting thread...\n");
    _mm_protect(protected_page);

    for (int i = 0; i < 100; ++i) {
        SwitchToThread();
    }

    printf("executing legitimate page...\n");
    protected_function original_func = (protected_function)protected_page;
    int res = original_func();
    printf("executed safely, returned %d\n", res);

    for (int i = 0; i < 100; ++i) {
        SwitchToThread();
    }

    int seconds_elapsed = 0;
    while (1) {
        SleepEx(1000, FALSE);
        seconds_elapsed++;
        printf("heartbeat: %d\n", seconds_elapsed);

        if (g_num_clones > 2 && seconds_elapsed == 10) {
            printf("executing trap page...\n");
            unsigned char* clone_data = (unsigned char*)g_clones[2];
            clone_data[0] = 0x90;
            printf("trap execution detected, exiting.\n");
        }
    }

    return 0;
}