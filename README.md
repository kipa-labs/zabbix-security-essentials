# K-57 Security Essentials for Zabbix: Linux

Security detection for any Linux distribution, running on the Zabbix agent you already
have. No second agent to install, no EDR licence to buy.

By [Kipa Labs](https://kipalabs.com.br)

## Why this exists

EDR products are priced for companies that have a security budget. Most Linux fleets don't
have one. They do have a Zabbix agent on every host, and that agent can already see what an
intruder cannot hide: logins failing in bulk, a shell opening back to the attacker, a key
left behind in `authorized_keys`, something running out of `/tmp`.

Collecting that is the easy part. The work is in the threshold: how many failures mean an
attack instead of a colleague who forgot the password, and what you do when the alert fires
at 3am. That's what these templates carry.

## This repository: the free tier

| # | Detection | MITRE ATT&CK |
|---|---|---|
| 01 | SSH brute force, counted per source IP | [T1110](https://attack.mitre.org/techniques/T1110/) |
| 02 | Active reverse shell | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |

Tested on Zabbix 7.0 LTS and 8.0 LTS. The export is in 6.4 format, so it imports on 6.4,
7.0 and 8.0 alike.

## Install

1. Copy `scripts/k57_linux_checks.conf` to `/etc/zabbix/zabbix_agent2.d/`
   (or `/etc/zabbix/zabbix_agentd.d/` for the classic agent).
2. Check that your agent config includes that folder. Open
   `/etc/zabbix/zabbix_agent2.conf` and look for an `Include` line. Distribution packages
   usually ship `Include=/etc/zabbix/zabbix_agent2.d/*.conf`, which is what you want. Some
   builds, the official container image among them, include only
   `zabbix_agent2.d/plugins.d/*.conf`, and then both items come back as
   `ZBX_NOTSUPPORTED: Unknown metric`. Add the line yourself if it is missing.
3. Restart the agent: `systemctl restart zabbix-agent2`
4. Import `templates/k57_linux_cyber_free.yaml` in the frontend and link it to a host.
5. Set `{$K57_SSH_FAIL_LIMIT}` to taste. The default is 10 failures from one IP in 5
   minutes. An internet-facing host will want a higher number.

The monitored host needs `bash`, `awk` and `ps`, plus read access to the systemd journal or
`/var/log/auth.log`. If the journal is restricted, add the `zabbix` user to the
`systemd-journal` group.

## Check that it works

A template that looks right and never fires is worse than no template, because you stop
watching. So the proof ships with it. The script triggers each detection on purpose against
a throwaway host and records three values: before, during the attack, and after you undo it.

```bash
K57_HOST=127.0.0.1 K57_PORT=10150 K57_CT=<test-container> scripts/verify_k57_linux_free.sh
```

```
Agent: 6.4.21  |  test host: k57free
PASS  01 SSH brute force                     normal=0 alert=14 normal=0
PASS  02 Active reverse shell                normal=0 alert=1 normal=0

RESULT: 2/2 detections proven (normal -> alert -> normal).
```

Exit 0 when both pass, 1 when any fails. It cleans up after itself, so you can run it twice
in a row. Don't point it at a production host: it writes fake failures to the auth log and
spawns a shell process.

## Full tier

Eighteen more detections: privilege escalation through `sudoers` and UID 0 accounts,
persistence through `authorized_keys`, cron and systemd, rootkit tracks in
`ld.so.preload` and the kernel module list, cryptomining, outbound C2 connections, a
firewall that got emptied, and integrity checks on `/etc/passwd`, `/etc/hosts`,
`/etc/resolv.conf` and `/bin/bash`. Every item carries its MITRE ATT&CK tag, and the
incident response playbook tells you what to look at first for each alert.

[kipalabs.gumroad.com](https://kipalabs.gumroad.com)

## Contributing

If a detection fires on something legitimate in your environment, open an issue with the
distribution, the Zabbix version and the value you saw. Threshold reports are the most
useful thing you can send: a number that works on our fleet may be wrong on yours.
