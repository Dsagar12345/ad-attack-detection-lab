# The five rules

The rules themselves are in [savedsearches.conf](../splunk/ad_attack_detection/default/savedsearches.conf). This page explains why each one looks the way it does, what can fool it, and what to do first when it fires. After you change a rule, run `start-lab.cmd` again to put it to use.

All five read the Security log of the domain controller, because every sign-in to the domain leaves a trace there, whichever computer it started from.

## 1. Password spraying

**The attack.** Try one common password on every account. A single try each doesn't lock any account, so nobody notices. ([T1110.003](https://attack.mitre.org/techniques/T1110/003/))

**In the logs.** Failed sign-ins look different depending on how they were tried, so the rule reads all of them:

| Event | Meaning |
| --- | --- |
| 4625 | A sign-in to this server failed |
| 4771 | Kerberos: the password was wrong |
| 4768 with status 0x6 | Kerberos: there is no such account |
| 4776 | The server checked a password for another computer |

**It fires when** at least 5 accounts fail from one address within 10 minutes. The 10 minutes slide along with the events. With fixed blocks of 10 minutes, a spray that starts at the end of a block would be cut in two and could stay under the limit.

**False alarms.** Many people can share one address, for example behind a VPN. On the day after a password change, that can look like a spray. So can a restart of the domain controller, because in its first seconds it answers every sign-in with "no such user".

**What it misses.** Somebody patient, who tries 4 accounts every 10 minutes, or who uses many addresses. The alert also comes only once in 16 minutes, so it doesn't name a password that is guessed after it. The dashboard does, which is why step 3 below matters.

**If it fires**

1. Read "Signed in as" in the alert. Those passwords have been guessed, so reset them first.
2. Find the computer with that address. If it belongs to an employee, it may be infected.
3. Click the alert on the dashboard to see what the address did next.

## 2. AS-REP roasting

**The attack.** Kerberos normally wants proof that you know the password before it hands out a ticket. An account can be set to skip that. Then anyone gets its ticket, part of which is encrypted with a key made from the password, and can guess the password offline. ([T1558.004](https://attack.mitre.org/techniques/T1558/004/))

**In the logs.** Event 4768 with `PreAuthType` 0. An ordinary sign-in has 2.

**It fires** every time such a ticket is handed out.

**False alarms.** If an old program really needs this setting, each of its sign-ins fires. The better fix is to get rid of the setting.

**What it misses.** The guessing itself happens on the attacker's computer and leaves no trace, so this ticket is the only chance to see it.

**If it fires**

1. Turn the setting off for that account ("Do not require Kerberos preauthentication").
2. Give the account a new, long password, because the old one can still be guessed.
3. Check whether the address also shows up in other alerts.

## 3. Kerberoasting

**The attack.** Any user may ask for a ticket to any service. Part of the ticket is encrypted with a key made from the password of the service's account, so it can be guessed offline as well. ([T1558.003](https://attack.mitre.org/techniques/T1558/003/))

**In the logs.** Event 4769, one for each ticket. That is also what ordinary work looks like, so a single event proves nothing.

**It fires when** one account does any of these:

- It asks for tickets to 3 or more services within 10 minutes. People use one or two, and the attack usually takes all of them.
- It asks for a ticket to `svc_payroll`. No program uses that account. It only exists to be found.
- It gets a ticket with the old RC4 encryption, for a service that isn't known to need it.

**Why not just look for RC4?** That is [the usual rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml), because RC4 tickets are the easiest to guess and the tools ask for them. But [Microsoft's updates from April 2026](https://support.microsoft.com/kb/5073381) made AES the default, so RC4 is only left where somebody allowed it on purpose. In this lab that is `svc_web`, the old intranet site. A rule that only looks for RC4 would raise an alert whenever somebody opens the intranet, and would miss the other three tickets that the attack takes. Services like that one are listed in [rc4_services.csv](../splunk/ad_attack_detection/lookups/rc4_services.csv). The trial version of Windows is a little older than Microsoft's change, so the setup turns the new default on.

**False alarms.** Monitoring programs and vulnerability scanners do talk to many services. Tickets to ordinary servers are left out, because their account names end in `$` and their passwords are long and random.

**What it misses.** Somebody who takes a single AES ticket for a real service.

**If it fires**

1. Ask the person whether they did this. If not, their password is known to someone else, so reset it.
2. Change the passwords of all the services named in the alert, starting with the oldest and shortest.
3. Move those services to managed accounts (gMSA), whose passwords are long and change by themselves.

## 4. DCSync

**The attack.** Domain controllers copy the password database from each other. Whoever has the right to do that can pretend to be one and ask for the password hash of any account. ([T1003.006](https://attack.mitre.org/techniques/T1003/006/))

**In the logs.** Event 4662 with the ID of the right that was used. It doesn't say where the request came from. Event 4624, the sign-in just before it, does, and both carry the same logon ID, so the rule joins them.

**It fires when** the account isn't a domain controller, or when it is one but the request came from another address.

That second half matters. [The usual rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_non_machine_account.yml) skips every account that ends in `$`, to leave out domain controllers. An attacker who has the domain controller's own account then goes unseen. One of the test recordings does exactly that, and this rule catches it.

By default, Windows doesn't log this for computer accounts at all. [2-set-up-domain.ps1](../windows/2-set-up-domain.ps1) turns that on for everyone.

**False alarms.** Some programs really copy the directory, such as Microsoft Entra Connect. Add their account and address to [domain_controllers.csv](../splunk/ad_attack_detection/lookups/domain_controllers.csv). A domain controller also asks itself for a copy now and then, for example after a restart, so its own addresses are in that list too. Its IPv6 address is different in every new lab, so the list accepts any that starts with `fe80::`. Nothing else here can reach it over IPv6, but in a real network, write down the exact address.

**What it misses.** Somebody who is already on a domain controller and copies the database file itself. Or who signs in with a domain controller's account and copies more than 15 minutes later, because the rule then no longer sees the address.

**If it fires**

1. Treat it as an emergency. The attacker may now have the password hashes of every account.
2. Disable the account and disconnect the computer it came from.
3. Reset the password of `krbtgt` twice, and those of all administrators. Until then, the attacker can make tickets for any account.

## 5. New domain admin

**The attack.** Make a second way in, in case the first one is closed. Here that is a new account with a name like the helpdesk's, added to Domain Admins. ([T1098.007](https://attack.mitre.org/techniques/T1098/007/))

**In the logs.** Events 4728, 4732 and 4756 for the three kinds of groups, and 4720 when an account is created. The alert says how long before the account was made, because a new account that becomes an administrator within seconds is rarely the helpdesk's work.

**It fires** every time somebody is added to one of the groups in [admin_groups.csv](../splunk/ad_attack_detection/lookups/admin_groups.csv). Those are recognised by the number at the end of their ID, so it also works when Windows is in another language.

**False alarms.** Real changes by real administrators. There should be few, and each should have a request behind it.

**What it misses.** Power that doesn't come from one of these groups directly. `svc_backup` in this lab can read every password and isn't in any of them. A group can also be a member of another group, and the rule doesn't look inside.

**If it fires**

1. Ask the administrator named in the alert. If they don't know about it, their account is being used by someone else.
2. Disable the new account and remove it from the group. Don't delete it yet, because its history is evidence.
3. Look for what came before. Getting this far usually takes one of the other four attacks.

## Names that an attacker chooses

Some of the names in an alert are chosen by the attacker, such as that of a new account, or of their own computer. In an earlier version, a comma or a backslash in such a name cut the alert off, so the dashboard showed neither the time nor what had happened. That didn't even take an attacker, because many companies write names as "Mehta, Rohan".

- `json_object` writes every alert now ([macros.conf](../splunk/ad_attack_detection/default/macros.conf)), so no character in a name can break it. One of the tests tries such a name.
- When you click an alert, the dashboard searches for its address as plain text (`|s` in [attacks.xml](../splunk/ad_attack_detection/default/data/ui/views/attacks.xml)). Otherwise, a computer's name could change what you search for.
