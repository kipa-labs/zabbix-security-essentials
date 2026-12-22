# K-57 Security Essentials for Zabbix — Linux

Behavioural security detection for any Linux distribution, using the Zabbix agent you
already have installed. No extra agent, no EDR licence.

By [Kipa Labs](https://kipalabs.com.br)

## Why this exists

Endpoint detection products are priced for companies with a security budget. Most Linux
fleets do not have one — but they do have a Zabbix agent on every host. These templates use
that agent to catch the behaviour an intruder cannot avoid: failing logins in bulk, opening
a shell back to themselves, leaving a key behind, running something out of `/tmp`.

What matters here is not the collection. It is the **calibrated alert**: a threshold with a
written reason, and a playbook that says what to do when it fires.

## This repository: the free tier

| # | Detection | MITRE ATT&CK |
|---|---|---|
| 01 | SSH brute force, counted per source IP | [T1110](https://attack.mitre.org/techniques/T1110/) |
| 02 | Active reverse shell | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |

Tested on Zabbix **7.0 LTS** and **8.0 LTS**. The export is in 6.4 format, which imports
on 6.4, 7.0 and 8.0.

## Install

1. Copy `scripts/k57_linux_checks.conf` to `/etc/zabbix/zabbix_agent2.d/`
   (or `/etc/zabbix/zabbix_agentd.d/` for the classic agent).
2. Restart the agent: `systemctl restart zabbix-agent2`
3. Import `templates/k57_linux_cyber_free.yaml` in the Zabbix frontend and link it to a host.
4. Adjust `{$K57_SSH_FAIL_LIMIT}` (default `10`) — failures from one IP in 5 minutes before
   the trigger fires.

Requires `bash`, `awk` and `ps` on the monitored host, and read access to the systemd journal
or `/var/log/auth.log`. On a restricted journal, add the `zabbix` user to the
`systemd-journal` group.

## Verify it actually works

Do not take our word for it, and do not take a green unit test for it either. The script
proves each detection in three steps against a **disposable** host: normal value, alert value
after a real mutation, and back to normal.

```bash
K57_HOST=127.0.0.1 K57_PORT=10150 K57_CT=<test-container> scripts/verify_k57_linux_free.sh
```

It exits 0 when both detections pass and 1 when any fails, and it undoes everything it
creates. Never point it at a production host: it writes to the auth log and spawns a shell.

## Full tier

The full tier adds 18 more detections — privilege escalation (`sudoers`, UID 0 accounts),
persistence (`authorized_keys`, cron, systemd), rootkit (`ld.so.preload`, kernel modules),
cryptomining, C2 connections, firewall tampering and file integrity — plus MITRE ATT&CK tags
on every item and the incident response playbook that says what to do when each one fires.

→ [kipalabs.gumroad.com](https://kipalabs.gumroad.com)

## Contributing

Found a false positive in your environment, or a detection that misses? Open an issue with
the distribution, the Zabbix version and the item value you saw. Threshold reports are the
most useful contribution: this only works if the alert is right for real fleets, not just ours.
