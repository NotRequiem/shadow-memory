#include "memory.h"
#include "entropy.h"

void* g_original_page = NULL;
size_t g_page_size = 0;
void** g_clones = NULL;
int g_num_clones = 0;
volatile LONG g_time_to_guard = 0;
volatile LONG g_signal_flag = 0;