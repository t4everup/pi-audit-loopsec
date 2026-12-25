#include <stdlib.h>

__attribute__((noinline)) void sink(char *cmd) { (void)system(cmd); }
__attribute__((noinline)) void handler(char *request) { sink(request); }
__attribute__((noinline)) void safe(char *request) { (void)request; (void)system("true"); }
__attribute__((naked, noinline)) void swapped(char *request) {
  __asm__("xchg %rax, %rdi\n\tcall sink\n\tret");
}

int main(int argc, char **argv) {
  if (argc > 1) handler(argv[1]);
  return 0;
}
