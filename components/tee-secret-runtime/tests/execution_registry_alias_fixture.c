/* TEST ONLY: if the alias guard is removed this tiny ELF exits successfully.
 * It fits below the bootstrap size cap, isolating object aliasing from bounds. */
__attribute__((noreturn)) void _start(void){
#if defined(__x86_64__)
 __asm__ volatile("mov $60, %%rax\n xor %%rdi, %%rdi\n syscall" ::: "rax","rdi","rcx","r11","memory");
#elif defined(__aarch64__)
 __asm__ volatile("mov x8, #93\n mov x0, #0\n svc #0" ::: "x8","x0","memory");
#else
#error Unsupported backend fixture architecture
#endif
 __builtin_unreachable();
}
