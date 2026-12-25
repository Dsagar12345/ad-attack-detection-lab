FROM kalilinux/kali-rolling
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates impacket-scripts netexec python3 smbclient \
 && rm -rf /var/lib/apt/lists/*
ENV PATH="/lab:${PATH}" HOME=/root
# The first run of nxc only sets up its own files, so get that out of the way. Asking for its
# version always ends with an error code.
RUN nxc --version || true
WORKDIR /lab
