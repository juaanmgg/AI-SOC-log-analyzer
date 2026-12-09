---
name: e2e-vm-test
description: Run the real E2E test (UFW, CLI and installed package) in a disposable WSL2 distro on Juan's Windows PC (scripts/e2e_wsl.ps1) or in the Multipass VM on the Mac (scripts/e2e_vm.sh), and interpret the result.
---

# E2E test with a real UFW

Checks the installed package against a real UFW on Ubuntu 24.04. Use it before a PR that
touches the firewall, CLI, Dockerfile or packaging, and before every release. Both scripts
run the same cases (`scripts/e2e_guest.py`).

## Where it runs

- **Juan's Windows PC (the main machine since 2026-12-08):** `scripts/e2e_wsl.ps1`, in the
  dedicated WSL2 distro `hawksift-e2e`. Never in Juan's `Ubuntu` distro: the cases change
  the firewall.
- **Juan's Mac:** `scripts/e2e_vm.sh`, in the Multipass VM `aisoc-e2e`.
- From a cloud session: it **can't** be done. Ask Juan for permission to run it on his
  machine with Remote Control, in the repo folder, with the PR branch already checked out
  (`git fetch origin <branch> && git switch <branch>`).

## Command

```powershell
pwsh scripts/e2e_wsl.ps1            # Windows: keeps the distro
pwsh scripts/e2e_wsl.ps1 -Destroy   # Windows: deletes it when done
```

```bash
scripts/e2e_vm.sh            # Mac: keeps the VM for inspection
scripts/e2e_vm.sh --destroy  # Mac: deletes it when done
```

They are idempotent: they reuse the distro or the VM, reinstall the package from the repo
and clean up earlier test rules. A non-zero exit code = some case failed. The first run on
Windows downloads Ubuntu 24.04 and packages (a few minutes).

## If it fails

1. Read which case failed in the output (`==> Running the E2E cases`).
2. Inspect: on Windows `wsl -d hawksift-e2e -u root`, on the Mac `multipass shell
   aisoc-e2e`; then `ufw status numbered` (with sudo on the Mac) and the analyzer logs.
3. On the Mac, if the VM does not answer over SSH, `multipass restart aisoc-e2e` and retry.
4. A real failure is fixed with a unit test that reproduces it first, like any bug (see
   `CLAUDE.md`).

## What goes into the PR

Only "E2E: OK (N cases)" or the case that failed and why. Never IPs or logs from Juan's
machine.
