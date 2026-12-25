# Active Directory attack and detection lab

[![Tests](https://github.com/Dsagar12345/ad-attack-detection-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/Dsagar12345/ad-attack-detection-lab/actions/workflows/tests.yml)

One command builds a small company network in Docker: a Windows Server 2025 domain controller, an attacker's Kali, an office computer and Splunk. Five attacks then take over the whole domain, one step at a time, and five Splunk rules catch every step.

![The Splunk dashboard with one alert for each of the five attacks](docs/dashboard.png)

My [AI SOC analyst](https://github.com/Dsagar12345/ai-soc-analyst) takes the first look at these alerts. It closes those with a harmless explanation, and writes a report about the others.

## The attacks

```mermaid
flowchart LR
    kali["<b>Kali</b><br/>10.10.10.30<br/>five attacks"] --> dc01
    office["<b>Office computer</b><br/>10.10.10.40<br/>ordinary work"] --> dc01
    dc01["<b>DC01, Windows Server 2025</b><br/>10.10.10.10<br/>domain corp.internal"] -- Security log --> splunk["<b>Splunk</b><br/>10.10.10.20<br/>five rules and a dashboard"]
```

Each attack starts with what the last one found:

| | Attack | What the attacker gets |
| --- | --- | --- |
| 1 | Password spraying | Rohan from sales uses `Winter@2026`, so the attacker can sign in as him. |
| 2 | AS-REP roasting | An old scanner account hands out a ticket that can be used to guess its password. |
| 3 | Kerberoasting | So do the service accounts. The one for backups has an easy password. |
| 4 | DCSync | That backup account may copy the password database. The attacker asks for the administrator's hash. |
| 5 | New domain admin | Windows accepts the hash like a password. The attacker makes an administrator of their own. |

## Results

<!-- results -->
| Attack | Caught | Alert after | What the alert said |
| --- | --- | ---: | --- |
| 1. Password spraying | yes | 67 s | Failed to sign in to 17 accounts. Signed in as rohan.mehta. |
| 2. AS-REP roasting | yes | 30 s | Got a ticket for old.scanner without knowing the password. It can be used to guess the password offline. |
| 3. Kerberoasting | yes | 19 s | Asked for tickets to svc_backup, svc_payroll, svc_sql, svc_web. Nobody has a reason to use svc_payroll, which is a decoy. |
| 4. DCSync | yes | 6 s | Copied passwords from the domain, but this account is not a domain controller. |
| 5. New domain admin | yes | 58 s | it.helpdesk2 was added to Domain Admins, right after the account was created. |

The ordinary work of 13 people left 22 events in the logs and raised no alerts.
In total, the domain controller sent 321 events (0.4 MB). Measured on 25 December 2026.
<!-- end results -->

"Alert after" counts from the start of the attack. The rules run once a minute, so up to a minute of it is waiting. Password spraying takes about 40 seconds, so its alert can come while it is still going on.

Clicking an alert shows everything that its address did. This is the whole break-in, from the first wrong password to the new administrator:

![What the attacker's address did, minute by minute](docs/investigation.png)

## What I found

- **The usual rule for Kerberoasting now misses most of it.** [That rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_kerberoasting_activity.yml) looks for tickets with the old RC4 encryption, but [Microsoft made AES the default in 2026](https://support.microsoft.com/kb/5073381). In this lab, it sees only one of the four stolen tickets. It also raises an alert when Priya from HR opens the intranet, which still needs RC4. The rule here counts how many services one account asks for, and watches a decoy that nobody should use.
- **A rule for DCSync has to look at the address too.** Domain controllers copy passwords from each other all the time, so [the usual rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_ad_replication_non_machine_account.yml) skips every account whose name ends in `$`, as theirs do. One of the recorded attacks uses the domain controller's own account, and that rule misses it. The rule here notices that the request came from another address.
- **A name can break an alert.** Attackers choose some of the names in the logs, and many companies write names as "Mehta, Rohan". In an earlier version, that comma cut the alert off, and the dashboard showed neither the time nor who was added. [docs/rules.md](docs/rules.md#names-that-an-attacker-chooses) says how the alerts are written now.
- **Windows doesn't watch everyone by default.** A new domain controller logs who copies the password database only if it is a user or an administrator, and not if it is a computer account. The setup turns that on for everyone.

## Run it

You need Windows 11, [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/), Git, 16 GB of memory and about 45 GB of free disk space. In Command Prompt:

```
git clone https://github.com/Dsagar12345/ad-attack-detection-lab
cd ad-attack-detection-lab
start-lab.cmd
```

The first start downloads about 11 GB, installs Windows Server and builds the domain. It says when the lab is ready, and prints the addresses and passwords. Later starts take a minute or two.

On Linux with KVM, copy `.env.example` to `.env`, fill it in, and run `docker compose up -d --build`.

Then open Splunk at http://localhost:8000 and run these one after the other:

```
docker compose exec office normal-day
docker compose exec kali attack 1
docker compose exec kali attack 2
docker compose exec kali attack 3
docker compose exec kali attack 4
docker compose exec kali attack 5
docker compose exec office report
```

`normal-day` lets twelve people and the administrator do ordinary work, which must not raise an alert. `report` compares the attacks with the alerts and updates the table above.

- `docker compose stop` stops the lab, and `start-lab.cmd` starts it again.
- `docker compose down -v` deletes the domain and the logs, so the next start builds new ones.

### If something goes wrong

- **Docker cannot use virtualization.** Task Manager > Performance > CPU has to say "Virtualization: Enabled". If it does, run `wsl --update` and `wsl --shutdown`, then start Docker Desktop again.
- **"Incorrect username or password" while downloading.** Docker's saved sign-in has expired. Run `docker logout` and try again.
- **Windows doesn't get ready.** Its screen is at http://localhost:8006. If it stays on the start logo for ten minutes, run `docker compose restart dc01`. Once the domain controller is on, `docker compose exec office setup-log` shows what the setup did.
- **"Clock skew too great".** The domain controller's clock is wrong, which can happen when the computer sleeps while the lab is on. Stop the lab and start it again.
- **An attack raises no alert.** Splunk doesn't repeat the same alert within 16 minutes, so wait that long before you run the same attack again.

## The rules

[docs/rules.md](docs/rules.md) explains for each rule what it looks for, what can fool it, and what to do first when it fires.

The tests run every rule on every recording in [tests/recordings](tests/recordings), and check that it fires on its own attack and stays quiet on the others. Some recordings are from this lab, and some from [other people's networks](https://github.com/splunk/attack_data), attacked with other tools. GitHub runs them in a real Splunk after every change. To run them yourself while the lab is on:

```
pip install -r tests/requirements.txt
python -m pytest
```

## What is in the repo

| Folder | What it is |
| --- | --- |
| [docker-compose.yml](docker-compose.yml) | The four computers and their network |
| [windows](windows) | Turns a new Windows Server into the domain, with its people, its weak spots and its logs |
| [kali/attacks](kali/attacks) | The five attacks, a few lines each |
| [office](office) | The ordinary work, and the report |
| [splunk/ad_attack_detection](splunk/ad_attack_detection) | The rules, the alerts and the dashboard |
| [tests](tests) | The recordings, and what each rule should say about them |

## Limits

- This is one domain controller with 19 people. In a big network, the numbers in the rules need tuning, and the lists of domain controllers and decoys need filling in.
- The weak spots are planted, but each one is a mistake that real companies make.
- Windows Server is a trial version for 180 days, and Splunk for 60. After that, you can switch Splunk to its free licence, which still searches but no longer raises alerts by itself, or ask for a [developer licence](https://dev.splunk.com/enterprise/dev_license), which lasts six months.
- Nobody can reach the lab from another computer. But its own computers can reach the internet and your home network, like any Docker container. They also share one network, so Kali can reach Splunk. A real company keeps its log server apart.
- The attacks only work inside this lab, on computers and passwords made for it. Never try them on a network that isn't yours.
