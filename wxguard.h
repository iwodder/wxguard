#ifndef WXGUARD_H
#define WXGUARD_H

#define COMM_LEN 16

enum { HOOK_MPROTECT = 1, HOOK_MMAP = 2 };

struct event {
	unsigned int pid;
	unsigned int uid;
	unsigned int prot;			/* PROT_* bits the kernel will apply */
	unsigned short hook;		/* HOOK_MPROTECT or HOOK_MMAP */
	unsigned short denied;		/* 1 if we returned -EPERM */
	char comm[COMM_LEN];
};

#endif
