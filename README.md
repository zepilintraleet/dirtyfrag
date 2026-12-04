# Dirty Frag (CVE-2026-43284) - Python PoC

Python PoC for the Dirty Frag xfrm-ESP path. The exploit enumerates setuid-root binaries, lets you pick a target, corrupts the file's page cache, and executes the target.

## How the vulnerability works

The bug is in XFRM ESP receive (`CVE-2026-43284`). The kernel decrypts ESP payloads in place, writing the decrypted data back into the received pages.

The exploit abuses this with `splice()`/`vmsplice()`:

1. Enters an unprivileged user namespace + network namespace and installs local XFRM ESP states.
2. Moves pages from the target file into a pipe with `splice()` and sends the UDP/ESP-encapsulated packet.
3. When the kernel processes the ESP packet, it decrypts in place and writes into the target file's page-cache pages.
4. The PoC writes the first 192 bytes of a small x86_64 ELF that calls `/bin/sh`, verifies the write, and executes the selected setuid-root binary.

## How to use

Requirements: Linux x86_64, Python 3, a vulnerable kernel, and unprivileged user/network namespaces enabled.

List setuid-root candidates:

```sh
python3 poc.py --list
```

Run interactively:

```sh
python3 poc.py
```

Target a specific file:

```sh
python3 poc.py --target /usr/bin/su
```

Test only the namespace/XFRM setup:

```sh
python3 poc.py --selftest
```

## References

- [v4bel/dirtyfrag](https://github.com/v4bel/dirtyfrag) - original research and C exploit by Hyunwoo Kim (@v4bel)
- [CVE-2026-43284](https://nvd.nist.gov/vuln/detail/CVE-2026-43284) - xfrm-ESP page-cache write
- [CVE-2026-43500](https://nvd.nist.gov/vuln/detail/CVE-2026-43500) - rxrpc page-cache write 
