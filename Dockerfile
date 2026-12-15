# Minimal local replica of the challenge service.
# Native Ubuntu 20.04 glibc 2.31, no nsjail/PoW (those need the kctf image and privileges).
# Pinned Ubuntu 20.04 base (multi-arch index digest).
FROM ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/* \
 && test "$(dpkg-query -W -f='${Version}' libc6)" = "2.31-0ubuntu9.17"

RUN useradd --create-home --uid 1000 user
WORKDIR /home/user

# dist/rusty_ptrs is the pristine official binary: stock interpreter and no
# RUNPATH, so it uses the container's native Ubuntu 20.04 glibc 2.31.
COPY dist/rusty_ptrs ./rusty_ptrs
COPY flag.txt ./flag.txt
RUN chmod 555 rusty_ptrs \
 && chmod 444 flag.txt

USER user
EXPOSE 1337
CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:./rusty_ptrs"]
