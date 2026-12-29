FROM fedora-minimal:45

ARG BUILD_DIR=/usr/local/src/app

RUN dnf install -y make libbpf-devel bpftool clang
RUN mkdir ${BUILD_DIR}

WORKDIR ${BUILD_DIR}
ENTRYPOINT ["make", "-f", "build/Makefile.bpf"]
CMD ["all"]
