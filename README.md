<p align="center">
  <img src="assets/icons/gerberos.svg" alt="gerberos" width="256" height="256">
</p>

# gerberos

gerberos scans sources for lines matching regular expressions and containing IPv4 or IPv6 addresses and performs actions on those addresses.
Possible sources are (not necessarily existant) non-directory files, systemd journals, kernel messages, and standard outputs of arbitrary processes.
Addresses can be logged or added to ipsets or nft rulesets that gerberos will manage autonomously.

Minimal additional logic is applied. This is to adhere to the [Unix philosophy](https://en.wikipedia.org/wiki/Unix_philosophy), but impacts gerberos' out-of-the-box usefulness for specific use cases when compared to tools like [fail2ban](https://github.com/fail2ban/fail2ban).

## Current status

While this repository does not get much commits nowerdays and might go without major changes even over longer periods spanning multiple years, that is because the software is pretty much feature complete (and *possibly* bugfree) and doing its work quietly in the background. In fact, it is run on multiple servers for years now without any problems. That said, the software is still maintained and this text will stay here as long as the software is maintained.

If you find any bugs or want any features (without breaking the philosophy of minimal additional logic), do not hesitate to fill a new issue.

## Requirements

### ipset backend

- ipset 6.34
- iptables 1.6.1

### nft backend

- nftables v0.9.3 (tested on Ubuntu 20.04)

### Development only

- Go 1.24
- GNU Make 4.3 (optional)
- pgrep (system tests only, optional)

## Security considerations

- **Spoofable sources.** Packets without a completed handshake (blocked SYNs in the kernel log, UDP, ...) carry attacker-chosen source addresses. A rule banning those addresses can be abused to get arbitrary hosts banned. Use the `ignore` option for hosts you depend on (gateway, DNS, monitoring, admin networks) and prefer rules based on completed sessions, e.g. failed logins. Loopback, link-local, multicast and the host's own addresses are always ignored by default.
- **IPv6.** Single addresses are trivially rotated within a /64. Consider `ipv6Prefix = 64`.
- **Capacity.** With the ipset backend, no more than `maxElements` addresses can be banned at once.
- **Forwarded traffic.** By default only traffic to the host itself is blocked. Set `forward = true` to also block forwarded traffic (containers, NAT).
- **Persistence.** Bans are saved at shutdown and every `saveInterval`. The save file must be a regular file with a single hard link, owned by the gerberos user and not writable by others, stored in a directory that is also owned by the gerberos user and not writable by others. Use a directory only gerberos can write to (the example service file uses `StateDirectory`).
- **Log lines** larger than 1 MiB are discarded, not scanned.

## Usage

```
gerberos [global flags] [command] [arguments]

Commands:
  run                   Run the daemon (default if no command is given)
  check                 Validate the configuration and exit
  test RULE [FILE|-]    Feed lines through a rule and print the matches
  list                  List the current bans
  ban ADDR DURATION     Ban an IP address
  unban ADDR...         Remove bans of IP addresses or networks
  flush                 Remove all bans
  save                  Write the bans in save file format to stdout
  version               Print version information

Global flags (also accepted after the command):
  -c, --config PATH     Configuration file (default ./gerberos.toml, env GERBEROS_CONFIG)
  -l, --log-level LVL   Override logLevel of the configuration (debug, info, warn, error)
      --version         Print version information and exit
  -h, --help            Print help, "gerberos COMMAND -h" for help on a command
```

`gerberos -c gerberos.toml` keeps working as before and runs the daemon.

- `run --dry-run` neither touches the backend nor performs actions, but logs every match (like `["log", "extended"]`). No privileges are needed.
- `check` validates the configuration including all rules without touching the backend or starting sources. It is suitable for `ExecStartPre=` and CI.
- `test` helps writing regexps: it applies a rule's regexps, the ignore list and the occurrences to lines read from a file, from stdin (`-`) or, if omitted, from the rule's source until interrupted. Matches go to stdout (`--json` for one object per match), a summary goes to stderr. `--regexp` tries an expression without editing the configuration, `--no-occurrences` disables the occurrences option. Note that lines are timestamped when read, so occurrences of an old log are counted as if they happened right now; `test` prints a warning in that case.
  ```
  journalctl -u sshd -n 5000 | gerberos test sshd -
  ```
- `list`, `ban`, `unban`, `flush` and `save` operate directly on the sets of a running gerberos, there is no IPC. They need the same privileges as the daemon (`CAP_NET_ADMIN`) and use the backend, `ipv6Prefix` and `ignore` options of the configuration. `ban` refuses addresses on the ignore list unless `--force` is given. `flush` asks for confirmation, `-y` skips it and is required if stdin is not a terminal.

Exit codes: 0 success (`test`: at least one match), 1 nothing found (`test`: no match, `unban`: address not banned), 2 usage error or invalid configuration, 3 backend error, 4 aborted at a confirmation prompt.

## Build

`make build`

## Test

### Unit tests only

`make test`

### Unit and system tests

Requires ipset, iptables, and nftables to be installed.

`make test_system`

## Example configuration file (TOML)

See [gerberos.toml](gerberos.toml).

## Example systemd service file

See [gerberos.service](gerberos.service).
