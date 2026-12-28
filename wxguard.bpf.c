#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "wxguard.h"

#define PROT_WRITE	0x2
#define PROT_EXEC	0x4
#define EPERM		1

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Set by the loader between open and load. Empty = deny nobody. */
const volatile char target_comm[COMM_LEN] = "";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline bool is_target(const char *comm)
{
	return false;
}

static __always_inline int check(unsigned long prot, int hook)
{
	return 0;
}

SEC("lsm/file_mprotect")
int BPF_PROG(wx_mprotect, struct vm_area_struct *vma, unsigned long reqprot,
		 unsigned long prot, int ret)
{
	if (ret != 0)		/* an earlier BPF LSM program already denied */
		return ret;
	return check(prot, HOOK_MPROTECT);
}
