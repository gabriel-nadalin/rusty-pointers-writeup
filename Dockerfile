# Minimal local replica of the challenge service.
# The challenge process runs with the shipped glibc 2.31 (dist/ld-2.31.so +
# dist/libc-2.31.so), byte-identical to what the exploit's offsets are read
# from. No nsjail/PoW (those need the kctf image and privileges).
#
# Pinned Ubuntu 20.04 base (multi-arch index digest) is only used for socat,
# /bin/sh and useradd; its own glibc does not affect the challenge process.
FROM ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 1000 user
WORKDIR /home/user

# Pristine official binary and flag.
COPY dist/rusty_ptrs ./rusty_ptrs
COPY flag.txt ./flag.txt

# Shipped glibc 2.31 runtime, arranged under /home/user/glibc with SONAME
# symlinks (same layout as dist/lib for the local build copy).
COPY dist/ld-2.31.so dist/libc-2.31.so dist/libpthread-2.31.so dist/libgcc_s.so.1 ./glibc/
COPY dist/lib/libdl.so.2 ./glibc/libdl.so.2
RUN cd glibc \
 && ln -sf ld-2.31.so ld-linux-x86-64.so.2 \
 && ln -sf libc-2.31.so libc.so.6 \
 && ln -sf libpthread-2.31.so libpthread.so.0

# socat runs /bin/sh (container libc); the wrapper execs the challenge under the
# shipped loader with the shipped libs (per-process, not LD_LIBRARY_PATH).
COPY run.sh ./run.sh
RUN chmod 555 rusty_ptrs run.sh \
 && chmod 444 flag.txt

USER user
EXPOSE 1337
CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:./run.sh"]
