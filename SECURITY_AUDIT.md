# Security audit of gerberos

**Scope and method.** Manual read of all non-test Go code, the config, the systemd unit, the Makefile and the CI workflow. Two boundaries were taken as given: the admin, config and server are trusted, and applications log correctly. Log injection and config-driven command execution are therefore excluded. The attacker is a remote party who controls their own source address(es), can send traffic that gets logged, and can send spoofed-source packets where a protocol allows it.

`govulncheck` was not available, so it was not run. The tests were not run either.

## Status

All findings below have been addressed on branch `secaudit`, with one correction to item 9: `CAP_NET_RAW` **is** required by iptables/ip6tables (they open a raw socket), so it was kept for the ipset backend. The remaining item 9 points, item 8 and item 10 are covered by the hardened `gerberos.service`, atomic `0600` save files with ownership checks, and the updated CI workflow and release checksums. Not addressed: `reject` vs. `DROP` differences between the backends, and SIGKILL or crash still lose bans made since the last periodic save (default every 5 minutes).

New options: `ignore`, `noDefaultIgnore`, `maxElements`, `ipv6Prefix`, `forward`, `saveInterval` (see `gerberos.toml`).

## Summary

| # | Severity | Finding |
|---|---|---|
| 1 | Medium | Spoofed-source packets can get any IP banned |
| 2 | Medium | Bans silently stop working when the ipset fills, and IPv6 bans are trivially evaded |
| 3 | Medium | Restart can lift all bans (ipset save/restore bugs) |
| 4 | Low–Med | A single oversized log line blinds a rule for about 5–10 s, and the missed lines are never replayed |
| 5 | Low–Med | Bans only cover the INPUT path, so forwarded traffic (Docker, NAT) is unprotected |
| 6 | Low | Sub-second or zero ban durations become permanent bans |
| 7 | Low | Unbounded `occurrences` registry |
| 8 | Low | Save-file handling is trusting and loosely permissioned |
| 9 | Low | systemd unit is not hardened, and child processes inherit `CAP_NET_ADMIN` |
| 10 | Info | CI and supply-chain hygiene |

## Findings

### 1. Spoofed-source bans (medium)

The shipped example rule bans `SRC=%ip%` from `[UFW BLOCK] … SYN` kernel log lines. The log is correct, but the source address in a SYN is attacker-chosen. Anyone who can send spoofed SYNs to a closed port can make gerberos ban the gateway, DNS or monitoring hosts, or an admin's IP. There is no allowlist, so the program cannot stop this.

- Add an `ignore = [CIDR…]` option that is always checked before banning. It should default to loopback, link-local and the host's own addresses.
- Document that rules fed by unconnected packets (UFW, kernel, UDP) are spoofable. Only rules keyed on completed TCP sessions are safe.

### 2. ipset capacity and IPv6 evasion (medium)

- `ipset create … hash:ip timeout 0` (`internal/backends.go:80`) uses the default `maxelem` of 65536. Once the set is full, every `ipset add` fails and is only logged as a warning. A botnet can exhaust the set, and after that nothing new gets banned.
- Bans are per `/128` for IPv6. A host with a `/64` has 2^64 addresses, so it can rotate source addresses and never be banned. Each rotated address also adds an `occurrences` entry (item 7) and, once banned, a set element.
- Fix: add a configurable `maxelem`, and an IPv6 prefix option (for example, ban `/64` using `hash:net`).

### 3. Restart can lift bans (medium)

- `ipset save` with no set name dumps every ipset on the host. On the next start, `ipset restore` fails if another tool's sets already exist (fail2ban, for example). Restore aborts, the code falls through to `createIpsets`, and every ban is gone.
- `restoreIpsets` deletes the save file whether or not the restore succeeded (`internal/backends.go:132`), so a failed restore cannot be retried.
- Fix: run `ipset save gerberos4` and `ipset save gerberos6`, and delete the file only after a successful restore.
- Related: bans are saved only on graceful exit, which the README states. A crash, SIGKILL or power loss means the sets are rebuilt empty on the next start.

### 4. Oversized log line blinds a rule (low–medium)

`bufio.Scanner` stops with `ErrTooLong` on a line over 1 MiB (`internal/rule.go`), which ends that stream's reader. The process is then signalled, killed up to 5 s later, and respawned after another 5 s. The restart uses `tail -n 0` or `journalctl -n 0`, so everything logged in between is skipped. If an attacker can make an app log a very long line (a long URL or header, for example), they can repeat it to create recurring blind windows for brute-forcing.

- Fix: discard oversized lines instead of aborting. Use `bufio.Reader.ReadLine` or a custom split function, and keep reading.

### 5. Bans only cover INPUT (low–medium)

iptables jumps from `INPUT`, and nft uses `hook input` only. Traffic to Docker or Podman published ports, or to anything DNAT'd or forwarded, goes through `FORWARD` or `DOCKER-USER`, so those services are not protected. The README does not mention this.

- At minimum, document it. Better, offer an optional `FORWARD` or `prerouting` hook.

### 6. Duration validation (low)

`int64(d.Seconds())` truncates, so `500ms` becomes `timeout 0`, which ipset treats as permanent. Zero and negative durations are also accepted.

- Require a duration of at least 1s.

### 7. Unbounded `occurrences` registry (low)

It is swept only once per interval, and it has no size cap, unlike `aggregate`'s 100k limit. Combined with IPv6 rotation (item 2), this is a slow memory-growth path.

- Add a cap with eviction.

### 8. Save-file handling (low)

- `os.Create` uses default permissions (0666 minus umask) and follows symlinks. The README example is `./gerberos.save`, relative to the working directory.
- The restored contents go straight into `ipset restore` and `nft -f` with `CAP_NET_ADMIN`. A tampered nft file could contain `flush ruleset`.
- This is only exploitable if something other than the service can write there, so it fits within the trust boundary. Still, create the file with `0600` and `O_NOFOLLOW`, in a directory only the service can write to (`StateDirectory=` in systemd).

### 9. systemd and capabilities (low)

- `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN` are inherited across `exec`, so `tail`, `journalctl` and any process source run with `CAP_NET_ADMIN`. `CAP_NET_RAW` looks unnecessary for ipset, iptables and nft.
- The unit sets no `NoNewPrivileges=`, `ProtectSystem=strict`, `ProtectHome=`, `PrivateTmp=`, `RestrictAddressFamilies=` or `SystemCallFilter=`. It also has no `StateDirectory=` for the save file, and nothing grants log-read access (such as the `systemd-journal` group or `ReadOnlyPaths`).
- Commands are looked up via `PATH`. Under the trust model that is fine, but absolute paths or a fixed `PATH=` in the unit would remove the dependency.

### 10. CI and supply chain (info)

- The workflow uses `actions/checkout@v2` and `actions/setup-go@v2`, which are outdated and not pinned to commit SHAs. It runs the test suite under `sudo` on every pull request.
- Releases are tarballs with no checksums or signatures.
- Dependencies (`toml` 1.6.0, `zerolog` 1.34.0, `x/sys` 0.40.0) look current. Run `govulncheck ./...` in CI.

## Checked and found sound

- **Injection:** matched IPs go through `net.ParseIP` and are re-serialized with `ip.String()` before reaching `exec.Command` arguments or the nft element string. No shell is involved, so there is no argument or command injection from log content.
- **Regexes:** Go's RE2 engine runs in linear time, so there is no ReDoS. The aggregate registry is capped and mutex-protected, and the janitor stops on shutdown.
- **IPv4-mapped IPv6:** `::ffff:a.b.c.d` is normalized and banned as IPv4, which is consistent.
- **Data races:** the `occurrences` registry is only touched by a single worker per rule, and workers respawn sequentially.

## Suggested order

1. Item 3, the ipset save/restore fix. It is the clearest bug.
2. Item 1, the allowlist.
3. Items 6 and 4.
4. Item 2's `maxelem` and IPv6 prefix options.
5. The systemd hardening in item 9.
