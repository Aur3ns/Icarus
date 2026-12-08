
# Icarus — ICMP C2 Implant

**For authorized penetration testing only.**

---

## Overview

ICMP-based command & control implant. All communications are encrypted (AES-256-GCM, PBKDF2 600k iterations) and hidden inside ICMP Echo Request/Reply packets. No TCP, no UDP, no DNS — just ICMP.

**Phase 1** (current): listener + sleep/wake + stealth + anti-analysis.
**Phase 2** (next): bidirectional shell over ICMP (popen → encrypted reply).

---

## Project Structure

```
implant/
  icarus.c          Single-file C implant (~900 lines)
  Makefile           gcc build, strip, debug target

console/
  daedalus.py        Python ICMP trigger (sends encrypted commands)
```

---

## Build

### Implant (Linux, requires root to run)

```bash
cd implant
make            # builds + strips -> 23K binary
make debug      # builds with -g, no strip
```

Requires: `gcc`, `libssl-dev` (OpenSSL).

### Trigger (attacker machine)

```bash
pip install cryptography
```

---

## Usage

### Deploy implant

```bash
# Production: daemonizes, self-deletes, renames process, persists via cron
sudo ./icarus

# Debug: stays in foreground, prints to stderr
sudo ./icarus -d
```

### Send commands (from attacker)

```bash
# Put implant to sleep
sudo python3 console/daedalus.py 192.168.1.10 sleep -k <PSK>

# Wake it up
sudo python3 console/daedalus.py 192.168.1.10 wake -k <PSK>
```

The `-k` flag is required — no hardcoded default.

---

## Features

### Crypto
- AES-256-GCM encryption/decryption
- PBKDF2-SHA256 key derivation (600,000 iterations)
- Per-packet random salt + IV
- Key derived on the fly, wiped from memory after each packet

### Stealth
- Double-fork daemonization with setsid
- Process name masquerade (kworker/0:1, migration/0, ksoftirqd/0, etc.)
- Self-delete via /proc/self/exe + unlink
- Persistence: copies to hidden path + cron @reboot
- Decoy ICMP pings to public DNS (8.8.8.8, 1.1.1.1, 9.9.9.9)
- All sensitive strings XOR-encoded (invisible to `strings`)

### Anti-Analysis
- TracerPid debugger detection
- ptrace(TRACEME) self-attach
- LD_PRELOAD hook detection
- Timing-based single-step detection
- Sandbox scoring: CPU count, RAM, disk, analysis tool processes (hashed, not cleartext)
- Periodic re-check in supervisor loop
- On debugger: wipe key + exit. On sandbox: go dormant.

### Decoy Code
- Offensive dummy functions behind opaque predicates (never execute)
- Fake PAM hijack, kernel memory read, netfilter hook, eBPF loader, SELinux patch
- Fake sysmond monitoring daemon cover story
- All decoy strings XOR-encoded — `strings` sees nothing, disassembly sees realistic syscalls

### Resilience
- Supervisor process (fork + waitpid + restart)
- Exponential backoff on failure (5s → 300s max)
- Sleep/wake command support (dormant mode)

---

## Platforms

- **Linux**: full feature set (daemonize, persist, anti-analysis, decoy pings)
- **Windows**: basic support (hide console, ICMP listener, crypto)
- Portable IP/ICMP header structs (no BSD netinet dependency)

---

## Roadmap

| Phase | Description | Status |
|-------|-------------|--------|
| 1 | Clean rewrite, stealth, anti-analysis, decoy | Done |
| 2 | Bidirectional ICMP shell (popen + chunked reply) | Next |
| 3 | ICMP steganography (DPI evasion, OS fingerprint mimicry) | Planned |
| 4 | Daedalus TUI console + file transfer | Planned |
| 5 | Mesh, SOCKS proxy, ECDH key exchange, in-memory exec | Planned |

---

## Disclaimer

This tool is for authorized security testing and research only. Unauthorized use on systems you do not own or have explicit permission to test is illegal.

License: MIT (SkyM1raj 2025)
