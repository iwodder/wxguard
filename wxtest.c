/* wxtest: asks the kernel for memory that is writable and executable,
three different ways, and reports what the kernel answered. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

static void report(const char *what, int failed)
{
	printf("%-26s %s\n", what, failed ? strerror(errno) : "allowed");
}

int main(void)
{
	size_t len = 4096;
	char *p;

	/* 1. Write, then flip to execute: never both at once (W^X-friendly). */
	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) { perror("mmap"); return 1; }
	p[0] = (char)0xC3;			/* x86 "ret" */
	report("mprotect RW -> RX", mprotect(p, len, PROT_READ | PROT_EXEC) != 0);

	/* 2. Ask for write and execute together on an existing mapping. */
	report("mprotect RX -> RWX", mprotect(p, len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0);
	munmap(p, len);

	/* 3. Ask for write and execute together in a new mapping. */
	p = mmap(NULL, len, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	report("mmap RWX", p == MAP_FAILED);
	if (p != MAP_FAILED)
		munmap(p, len);
	return 0;
}
