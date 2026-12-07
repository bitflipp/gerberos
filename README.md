<p align="center">
  <img src="assets/icons/option-2-guardian-badge.svg" alt="gerberos" width="256" height="256">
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
