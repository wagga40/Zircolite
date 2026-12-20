# Forgejo Actions

These workflows are a pre-flight mirror of `.github/workflows/`, used to run CI
on a self-hosted Forgejo instance before pushing to GitHub.

Forgejo uses `.forgejo/workflows/` when present, ignoring `.github/workflows/`.
GitHub uses `.github/workflows/`.

## Coverage

The mirror runs on one x86_64 Linux runner:

| Workflow | GitHub | Forgejo |
|---|---|---|
| `lint_python` | ubuntu-latest | same, in the Ubuntu job container |
| `tests` | {ubuntu, windows, macos} × {3.12, 3.14} | ubuntu × {3.12, 3.14} — 2 of 6 legs |
| `external_tests` | ubuntu-latest | same, on the host label; push and manual runs only, no `pull_request` |
| `tests` (`viewer` job) | ubuntu-latest | same, in the Ubuntu job container |
| `tests` (`viewer-browsers` job) | ubuntu-latest × {chromium, firefox} | same browsers, in Playwright's image |
| `build_pyinstaller` | linux x64/arm64, windows x64/arm64, macOS arm64; verify on clean runners and older distributions; release | linux x64 build, binary tests and package smoke in one job — 1 of 5 legs, no release |
| `docs` | none: Pages serves `docs/` from master | copies `docs/` from master to the runner host's web root, on the host label |

Windows, macOS and arm64 validation requires the GitHub matrix.

Tests and release builds compile the native flattening kernel while `pdm install`
installs the project, with `ZIRCOLITE_REQUIRE_NATIVE=1` so a failed compile fails the
job; the binary tests also check that the frozen binary selects it.

## Deliberate differences

**`pdm-project/setup-pdm` is replaced by `python -m pip install pdm`.** Bare
`uses:` references resolve through `data.forgejo.org`, which does not mirror
that action. pip yields the same toolchain without depending on the proxy.
`external_tests` skips `pdm` altogether and drives `run_external_tests.py`
from a temporary venv with only `rich` and `pyyaml`.

**`lint_python` and `tests` run in `ghcr.io/catthehacker/ubuntu:act-24.04`.** `actions/setup-python`
publishes Linux builds for Ubuntu only, and the runner's `ubuntu-latest` label
is a Debian image (`node:22-bookworm`), where the action fails with *"version
not found for this operating system"*. An Ubuntu job container makes it behave
as it does on GitHub.

`build_pyinstaller` uses the same dated `quay.io/pypa/manylinux_2_28_x86_64`
image as GitHub to target glibc 2.28. `tests/test_forgejo_workflows.py` checks
that the tags agree.

**The `tests` workflow's `viewer-browsers` job fetches its corpus with `git fetch`, not
`actions/checkout`.** `repository:` resolves against this Forgejo instance, which
does not hold `sbousseaden/EVTX-ATTACK-SAMPLES`, so the job fetches the same
pinned commit from github.com by hand. The `viewer` job runs in the Ubuntu job
container, like `tests` (it is Node-only and installs neither Python nor `pdm`);
`viewer-browsers` installs `pdm` with `pip`.

**`viewer-browsers` runs in `mcr.microsoft.com/playwright`, not the Ubuntu
container, and installs no browser.** The image already holds the browsers and
every library they load. In the Ubuntu container, `npx playwright install
--with-deps` spent about 70 s per job on apt downloads from this host, so that
command and GitHub's browser cache exist on GitHub only. Both forges drive the
same browsers, Chromium and Firefox, one per job. The image tag must name the
Playwright version in `gui/source/package-lock.json`, because each release looks
for its own browser builds: bump them together. `tests/test_forgejo_workflows.py`
checks both the matrices and the tag. The image has no C compiler and no
`unzip`. That job's package is therefore built with the Python flattening kernel
(`ZIRCOLITE_REQUIRE_NATIVE=0` for that job only; `tests` and `build_pyinstaller`
still require the compiled one) and extracted with `python -m zipfile`.

**`external_tests` runs on the `self-hosted` (host) label, not in a container.**
See the comment at the top of `external_tests.yml` — the harness computes its
own bind-mount paths, so it only works where the Docker daemon and the job share
a filesystem.

**`docs` exists only here.** GitHub Pages publishes `docs/` from master without a
workflow; this one copies it to `/srv/docs/Zircolite/` on the runner host, which
its web server exposes. It runs on the host label, on pushes to master that touch
`docs/` and on manual runs, never on `pull_request`.

**`external_tests` does not run on `pull_request`.** On GitHub it does, on a
disposable VM. Here it would run a pull request's code on the runner host
itself; see [Pull requests and the host runner](#pull-requests-and-the-host-runner).
Every branch pushed to this repository still runs it through `push`.

**`build_pyinstaller` installs Node before JavaScript actions.** Neither the
manylinux image nor this runner supplies it to job containers. The first step
runs `dnf -y module install nodejs:22/common`; the `/common` profile is required.

**`build_pyinstaller` is one leg in one job, with no release.** GitHub builds five
targets, verifies each archive on a separate clean runner and releases on a tag.
Here the linux-x64 leg builds, runs the binary tests and packages exactly as
GitHub does, then runs GitHub's verify smoke from the extracted archive at the
end of the same job: `--version`, the golden detection over
`sample_bitsadmin.evtx` and `--package`, which must write a real package
(`index.html`, `app.js`, `data/manifest.js` and events chunks). That job still has the project's Python environment
and pdm, so it is not the fresh runner GitHub's verify job is. Not mirrored:

- the runs in `rockylinux:8`, `debian:11` and `ubuntu:20.04`, including their
  `--package` runs that prove the bundled DuckDB loads on glibc 2.28, since job
  containers here get no Docker socket. The binary tests' glibc floor check,
  which reads every shipped ELF, does run.
- the release job: no `SHA256SUMS`, no attestations and no draft release.
- the arm64, macOS and Windows legs.

A push touching what ends up in a package stands in for GitHub's linux-x64
canary, and `workflow_dispatch` for its full build: only a manual run sets
`ZIRCOLITE_TEST_NETWORK=1` and tests `-U`. There is no tag trigger, no schedule
and no `dry_run` input.

**Actions are referenced by version tag, not commit SHA.** GitHub's
`build_pyinstaller` pins every action by SHA. Here `uses:` resolves through
`data.forgejo.org`, as in the other mirrors.

**Artifacts use `actions/upload-artifact@v3`.** Forgejo implements its upload
API; v4 is incompatible. The upload adds a zip wrapper around the release
archive, whose entries preserve executable permissions.

Both forges define `concurrency` groups on every workflow. Because this runner has
capacity 1, Forgejo sets `cancel-in-progress: true` unconditionally (whereas GitHub
cancels only pull requests and branch pushes) and omits `${{ github.event_name }}` outside
`build_pyinstaller`, where keeping it prevents a push from cancelling a manual `-U` run.

## Runner requirements

The `ubuntu-latest` jobs need nothing beyond a working Docker-backed runner
that can pull from `ghcr.io`, `quay.io` and `mcr.microsoft.com`; `build_pyinstaller` also reaches the
AlmaLinux mirrors for node.
The `external_tests` and `docs` jobs run directly on the runner host; `docs` needs
`git`, `node` and write access to `/srv/docs`. `external_tests` needs:

- `docker`, with a daemon able to **build** images (see below)
- `python3` with `venv`
- `git`
- `node` — `actions/checkout` and `actions/upload-artifact` are JavaScript
  actions and a host-mode job has no image to supply it

### Pull requests and the host runner

A host-label job runs as the runner's user, with no isolation, on a host that
keeps its state between jobs. Through the Docker daemon it needs, that user is
root on the host. Anyone whose code reaches this job can read the runner's
`.runner` registration file and impersonate it, leave something behind for the
next job, and collect the automatic token of later push jobs.

`external_tests.yml` therefore has no `pull_request` trigger. That is not enough
on its own: for `pull_request`, Forgejo uses the workflow files *from the pull
request*, so a PR can put the trigger back, or add a new workflow with
`runs-on: self-hosted`. The controls that hold are on the forge and the runner:

- Keep the repository private, or register the host runner only on this
  repository and only while nobody else can open pull requests against it.
- Do not approve workflow runs for pull requests from forks, and never use
  **Approve always** for them. Forgejo holds fork PRs from users with read access
  until someone approves them, and approving once runs whatever workflows that
  PR carries, including edits to `.forgejo/workflows/`.
- Run the host runner in ephemeral mode (`forgejo-runner register --ephemeral`,
  one job each) or in a VM that is reset after each job, so neither its token
  nor anything left on disk outlives a job.

See Forgejo's [Security of Pull Requests](https://forgejo.org/docs/latest/user/actions/security-pull-request/)
and [Securing Forgejo Actions Deployments](https://forgejo.org/docs/latest/admin/actions/security/#execution-on-host-host).

### Docker inside an LXC guest

If the runner host is an LXC guest, the Docker daemon cannot load the
`docker-default` AppArmor profile and every `RUN` step fails under both BuildKit
and the legacy builder:

```
unable to apply apparmor profile: apparmor failed to apply profile:
write .../attr/apparmor/exec: no such file or directory
```

`docker run --security-opt apparmor=unconfined` avoids it, but `docker build`
takes no equivalent flag and there is no daemon-level default. Unconfining the
guest (`lxc.apparmor.profile: unconfined`) does not help either — it removes the
host's confinement while dockerd carries on applying its own profile.

Docker enables AppArmor only when `/sys/kernel/security/apparmor` exists *and*
`/sys/module/apparmor/parameters/enabled` reads `Y`. Mask one of them in the
guest before Docker starts:

```
# /etc/systemd/system/docker.service.d/no-apparmor.conf
[Service]
ExecStartPre=-/bin/umount /sys/kernel/security
```

`docker info` should then no longer list `apparmor` under Security Options.
