#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "wxguard.h"

#define PROT_WRITE	0x2
#define PROT_EXEC	0x4
#define PROT_WX (PROT_WRITE | PROT_EXEC)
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
	if (target_comm[0] == '\0') return false;

	for (int i = 0; i < COMM_LEN; i++) {
		if (target_comm[i] != comm[i]) {
			return false;
		}
	}

	return true;
}

static __always_inline int check(unsigned long prot, int hook)
{
	if ((prot & PROT_WX) != PROT_WX) return 0;

	struct event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) return 0;

	ev->pid = bpf_get_current_pid_tgid() >> 32;
	ev->uid = bpf_get_current_uid_gid() & 0xFFFF;
	bpf_get_current_comm(ev->comm, COMM_LEN);
	ev->denied = is_target(ev->comm);
	ev->hook = hook;
	ev->prot = prot;

	int ret = ev->denied ? -EPERM : 0;

	bpf_ringbuf_submit((void *) ev, 0);
	return ret;
}

SEC("lsm/file_mprotect")
int BPF_PROG(wx_mprotect, struct vm_area_struct *vma, unsigned long reqprot,
		 unsigned long prot, int ret)
{
	if (ret != 0)		/* an earlier BPF LSM program already denied */
		return ret;
	return check(prot, HOOK_MPROTECT);
}

SEC("lsm/mmap_file")
int BPF_PROG(wx_mmap, struct file *file, unsigned long reqprot,
		 unsigned long prot, unsigned long int flags, int ret)
{

	if (ret != 0)		/* an earlier BPF LSM program already denied */
		return ret;

	return check(prot, HOOK_MMAP);
}
