#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <bpf/libbpf.h>
#include "wxguard.h"
#include "wxguard.skel.h"

static volatile sig_atomic_t stop;

static void on_sigint(int sig)
{
	(void)sig;
	stop = 1;
}

static int handle_event(void *ctx, void *data, size_t size)
{
	const struct event *e = data;

	(void)ctx;
	(void)size;
	printf("%-8s %-7u %-6u %-16s prot=%#x%s\n",
	       e->hook == HOOK_MPROTECT ? "mprotect" : "mmap",
	       e->pid, e->uid, e->comm, e->prot,
	       e->denied ? "  DENIED" : "");
	return 0;
}

int main(int argc, char **argv)
{
	struct wxguard_bpf *skel;
	struct ring_buffer *rb = NULL;
	int err;

	if (argc > 2) {
		fprintf(stderr, "usage: %s [program-name-to-deny]\n", argv[0]);
		return 1;
	}

	skel = wxguard_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open the BPF object\n");
		return 1;
	}
	/* .rodata is still writable here: open has parsed the object,
	   load hasn't run the verifier yet. */
	if (argc == 2) {
		strncpy(skel->rodata->target_comm, argv[1],
			sizeof(skel->rodata->target_comm) - 1);

		if (strlen(argv[1]) > COMM_LEN-1) {
			fprintf(stderr, "WARN: name exceeded %d characters, ", COMM_LEN-1);
			fprintf(stderr, "matching against: %s\n", skel->rodata->target_comm);
		}
	}

	err = wxguard_bpf__load(skel);
	if (err) {
		fprintf(stderr, "failed to load (see the verifier log above)\n");
		goto cleanup;
	}
	err = wxguard_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "failed to attach: is bpf in /sys/kernel/security/lsm?\n");
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		err = -1;
		goto cleanup;
	}

	signal(SIGINT, on_sigint);
	printf("auditing W+X requests%s%s; Ctrl-C to stop\n",
	       argc == 2 ? ", denying them for " : "", argc == 2 ? skel->rodata->target_comm : "");
	printf("%-8s %-7s %-6s %-16s %s\n", "HOOK", "PID", "UID", "COMM", "REQUEST");
	while (!stop) {
		err = ring_buffer__poll(rb, 100 /* ms */);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "ring_buffer__poll: %d\n", err);
			break;
		}
	}

cleanup:
	ring_buffer__free(rb);
	wxguard_bpf__destroy(skel);
	return err < 0 ? 1 : 0;
}
