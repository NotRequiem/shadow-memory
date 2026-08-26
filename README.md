There's a function, called _mm_protect(), that receives the base address of a virtual page you want to protect from writes

The function when called proceeds to create 1:1 clones of such page: same permissions, same module address space, and same contents. We will call these shadow or mirror pages

A naive byte array sigscanner would scan for the assembly instructions/offsets of your legitimate page, by scanning the entire module space forwards or backwards

_mm_create_shadows() allocates a random number of clone pages sitting at the edges of your legitimate page, so that a scanner doing the above always finds a mirror page first

No thread is supposed to write to our shadow pages, hence why the code spawns a thread that infinitely checks if someone wrote to our shadow pages by comparing it with the original page

If the original page is the only one that mismatches with the shadow pages, we treat that as a legitimate write: our legitimate functions know where the original page is, but won't ever touch our shadows

The thread that compares shadows also applies, at random times, asynchronous guards to all pages, including the original page When a page guard exception occurs, it only allows execution if and only if it occurred in the original page

This prevents sigscanners from doing the same write to all pages (shadows and original) in order to bypass the memcmp comparison

The entropy is decided with hardware ASLR + RDSEED/RDRAND + RDTSC + BCryptGenRandom + a compile-time salt taken from the build of the binary + a deterministic randomness and mixture of stuff using SIMD instructions

The sigscanner could scan then for our legitimate functions instead, and follow the pointer references until it finds the original page

Therefore, calling _mm_protect on the .text pages where those functions reside is also recommended to protect them

To bypass this, you can query the RIP register of a legitimate thread and check in what page they land, bypassing the shadow memory. Therefore, shadow threads could be used too: clone exactly the behavior of the function you want to protect in one stub and spawn several threads with the same TLS state, properties, etc as the original thread executing that stub; each thread will write write to its shadow page and write the same contents as the original thread, and shadow threads should be created exactly at the same time as the original thread. Remove the memcmp comparison from above and only leave the page guard logic, whitelisting writes if the thread start address is one of our shadow threads or the original thread. Combine it by moving pages around (breaking runtime offsets) and encrypting/decrypting memory

The only thing that remains is protecting the detection logic itself, which goes out of scope: Obfuscating and virtualizing the detection routines, check that no other VEH is installed or that our stubs have not been modified, prevent thread hijacking and suspension, etc
