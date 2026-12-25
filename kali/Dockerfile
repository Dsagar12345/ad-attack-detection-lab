FROM kalilinux/kali-rolling

# On some networks, Kali's usual server sends something else than its files over plain http,
# and then nothing installs. So this uses https, and Kali's own server on Cloudflare. Kali's
# image comes without the certificates that https needs, so they are taken from Alpine's.
COPY --from=alpine:3 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
RUN echo 'Acquire::https::CAInfo "/etc/ssl/certs/ca-certificates.crt";' > /etc/apt/apt.conf.d/99-https \
 && sed -i 's|http://http.kali.org|https://kali.download|' /etc/apt/sources.list.d/kali.sources \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates impacket-scripts netexec python3 smbclient \
 && rm -rf /var/lib/apt/lists/*

ENV PATH="/lab:${PATH}" HOME=/root
# The first run of nxc only sets up its own files, so get that out of the way. Asking for its
# version always ends with an error code.
RUN nxc --version || true
WORKDIR /lab
