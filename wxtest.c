/* wxtest: asks the kernel for memory that is writable and executable,
four different ways, and reports what the kernel answered. */
#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#define CODE_LEN 8

static void report(const char *what, int failed)
{
	printf("%-26s %s\n", what, failed ? strerror(errno) : "allowed");
}

/*
 * mov %rdi,%rax ; fn -> rax
 * mov %rsi,%rdi ; string -> rdi
 * jmp *$rax     ; invoke fn with rdi
 */
static const unsigned char code[CODE_LEN] = { 0x48, 0x89, 0xf8, 0x48, 0x89, 0xf7, 0xff, 0xe0 };

// matches signature of assembly
typedef void (*fn)(int (*)(const char *), const char *);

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

	/* 4. Use a memfd to bypass wxguard */
	int fd = memfd_create("wxtest", MFD_CLOEXEC);
	if (fd < 0) { perror("memfd"); return 1; }

	// must size a memfd before writing/copying bytes
	if (ftruncate(fd, len) < 0) { perror("ftruncate"); return 1; }

	// MAP_PRIVATE has copy-on-write semantics, so memcpy would only be visible to this segment
	p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	report("mmap(memfd) RW", p == MAP_FAILED);

	memcpy(p, code, CODE_LEN);

	char *p2 = mmap(NULL, len, PROT_READ|PROT_EXEC, MAP_SHARED, fd, 0);
	report("mmap(memfd) RX", p2 == MAP_FAILED);

	((fn)p2)(puts, "Executed code stored inside mmap segment.");

	if (p != MAP_FAILED) munmap(p, len);
	if (p2 != MAP_FAILED) munmap(p2, len);
	if (close(fd) < 0) { perror("close"); return 1; }

	return 0;
}
