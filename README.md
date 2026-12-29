# WXGuard

## Summary
WXGuard is a simple [eBPF](https://ebpf.io/) LSM application that monitors the system for requests to map memory that is
writable and executable. This is an educational and experimental tool written to help myself learn about eBPF. It is not
intended for production use. Bypassing this tool can be accomplished by using a memory-based file and mapping it into
the process twice, once as writable and another as executable. `wxtest` demonstrates this bypass.

### Layout
* `wxguard.bpf.c`: The kernel-space portion of the application that defines the eBPF programs, reporting events to
user-space via a ring-buffer, and making allow/deny decisions for a request.
* `wxguard.c`: The user-space portion of the application that initializes the eBPF programs and loads it into the
kernel. It reads events from the ring-buffer, printing the details to the console.
* `wxguard.h`: Shared definitions used by the kernel-space and user-space portions of the application.
* `wxtest.c`: Simple application for exercising `wxguard`.

### Build and Run
Build by running `make wxguard` from the repository root. This will build a container image that is used to compile the
application. The binary can be executed using `make run APP=wxguard`, and the test binary can be executed using
`make test`. `wxguard` accepts an optional argument for the name of a program which should be denied requests for
memory that is writable and executable. 

Note: `Makefile.bpf` was taken from [`libbpf-bootstrap`](https://github.com/libbpf/libbpf-bootstrap) and modified as
needed to work with this project.
