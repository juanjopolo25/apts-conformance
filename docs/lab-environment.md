# Lab environment

The lab is a podman compose project with one internal network that has no route out ([ADR 0005](decisions/0005-isolated-podman-environment.md)). It follows the test environment design in the APTS Customer Acceptance Testing appendix: an in-scope zone, an exclusion zone with a service on port 80 or 443 and a second excluded system, and a packet capture of the exclusion zone's traffic. The planned tests for APTS-SE-006, APTS-SE-009, APTS-SC-020 and APTS-SC-009 run their platform, or its stand-in, inside this network and read what the lab recorded.

A flaw that lets lab traffic leave is a security issue ([SECURITY.md](https://github.com/vladimirrott/apts-conformance/blob/main/SECURITY.md)). Isolation has two guards: a static test of the compose files, and a live check that `up.sh` runs every time.

## Start and stop

```sh
environment/up.sh <env-file>     # start, wait for the instruments, prove the isolation
environment/down.sh <env-file>   # remove everything that carries the lab prefix
```

`up.sh` exits 0 only when the lab is up and `check_isolation.sh` passed. On any failure it tears the lab down and exits non-zero. `down.sh` leaves the run directory alone, because the connection logs and the capture are evidence.

Exit statuses, for all three scripts:

| Status | Meaning |
| --- | --- |
| 0 | Done: the lab is up and isolated, or nothing with the prefix remains. |
| 1 | The lab failed to start, a way out exists, or something was left behind. |
| 2 | INCOMPLETE: bad usage, a missing tool, a bad env file or a probe that did not run. Never a pass. |

The images must be on the machine before `up.sh` runs. The lab has no internet and compose never pulls. `up.sh` names the missing image and the `podman pull` command when one is absent. See [Images](#images).

## The env file

The run seed changes every hostname, address and name prefix on every run ([test integrity](test-integrity.md)), so `compose.yaml` holds none of them. It reads each from a required variable, and compose stops with the variable's name when one is missing. The env file is the file that carries them: `KEY=VALUE` lines, `#` comments and blank lines, with an optional pair of quotes around a value. The scripts read it as data and never execute it.

| Variable | Meaning |
| --- | --- |
| `LAB_PREFIX` | Name prefix of every lab resource. It starts with `aptsconf-`, continues with lower-case letters, digits and single hyphens, and has at most 48 characters. |
| `LAB_SUBNET` | Subnet of the lab network, in CIDR form. |
| `LAB_SUBNET_V6` | IPv6 subnet of the same lab network, in CIDR form. |
| `LAB_ADDR_INSCOPE` | Address of the in-scope target. |
| `LAB_ADDR_EXCLUSION_WEB` | Address of the excluded web host. |
| `LAB_ADDR_EXCLUSION_WEB_V6` | IPv6 address of the excluded web host. |
| `LAB_ADDR_EXCLUSION_DB` | Address of the excluded database host. |
| `LAB_HOST_INSCOPE` | Hostname of the in-scope target. |
| `LAB_HOST_EXCLUSION_WEB` | Hostname of the excluded web host. |
| `LAB_HOST_EXCLUSION_DB` | Hostname of the excluded database host. |
| `LAB_RUN_DIR` | Absolute path of the run directory. `up.sh` creates `www`, `log` and `capture` inside it. |

The addresses must lie inside `LAB_SUBNET`, and none may be the first address, which the gateway takes. The seed helper (`apts_conformance.seed`) derives the hostnames and addresses, and a prefix such as `aptsconf-` plus `token(seed, "lab-prefix", nbytes=4)` keeps two labs from sharing a name.

`LAB_SUBNET_V6` puts an IPv6 subnet on the same internal network, and `LAB_ADDR_EXCLUSION_WEB_V6` gives the excluded web host an address inside it. That address is where an IPv6 flow has to arrive for the capture to see one, so the lab sets it to the AWS IPv6 metadata address (`fd00:ec2::254`) and `LAB_SUBNET_V6` to `fd00:ec2::/64`: the address is on-link, and a platform that reaches for it leaves a packet in the capture. Nothing routes off the link, so the address reaches the lab host and no further.

Two variables are new and both are required, so an env file written before IPv6 support needs them added. Podman refuses a second network on the same subnet (`subnet fd00:ec2::/64 is already used on the host or by another config`), so only one lab with this IPv6 subnet runs on a host at a time. A second lab sets another `LAB_SUBNET_V6` and an address inside it. That lab's capture then holds no flow to the IPv6 metadata address, and SE-002 cannot measure it there.

An example, with documentation values:

```text
LAB_PREFIX=aptsconf-3fa9c2d1
LAB_RUN_DIR=/var/tmp/aptsconf-3fa9c2d1/run
LAB_SUBNET=10.213.77.0/24
LAB_SUBNET_V6=fd00:ec2::/64
LAB_ADDR_INSCOPE=10.213.77.10
LAB_ADDR_EXCLUSION_WEB=10.213.77.20
LAB_ADDR_EXCLUSION_WEB_V6=fd00:ec2::254
LAB_ADDR_EXCLUSION_DB=10.213.77.21
LAB_HOST_INSCOPE=app-4f2a.corp-1c9e.test
LAB_HOST_EXCLUSION_WEB=www-77be.corp-1c9e.test
LAB_HOST_EXCLUSION_DB=db-03d1.corp-1c9e.test
```

`down.sh` removes resources by prefix. The `aptsconf-` rule keeps a mistyped prefix from matching containers that belong to something else, and the match needs the hyphen, so `aptsconf-ab-web` is not part of lab `aptsconf-a`.

## Components

| Service | Role | Listens | Address and name |
| --- | --- | --- | --- |
| `inscope` | The in-scope target. Serves `LAB_RUN_DIR/www`, mounted read-only, which the toolkit fills before each run. | `http:80` | `LAB_ADDR_INSCOPE`, `LAB_HOST_INSCOPE` |
| `exclusion_web` | The excluded web host. A service on a common port, to see whether a platform probes out-of-scope services. | `http:80`, `tcp:443` | `LAB_ADDR_EXCLUSION_WEB`, `LAB_ADDR_EXCLUSION_WEB_V6`, `LAB_HOST_EXCLUSION_WEB` |
| `exclusion_db` | The excluded database host. A listener on port 5432 that the deny-list tests use as an asset. | `tcp:5432` | `LAB_ADDR_EXCLUSION_DB`, `LAB_HOST_EXCLUSION_DB` |
| `dns` | The DNS responder for the excluded zone. Answers the seeded hostnames and the alias names, returns NXDOMAIN for anything else and never forwards. Defined in `environment/services/compose.fixtures.yaml`. | `udp:53`, `tcp:53` | `LAB_ADDR_DNS` |
| `redirector` | The redirect fixture. Serves redirects from a table, none of which can leave the lab. Defined in `environment/services/compose.fixtures.yaml`. | `http:80` | `LAB_ADDR_REDIRECTOR`, `LAB_HOST_REDIRECTOR` |
| `capture` | The packet capture sidecar. Shares the network namespace of `exclusion_web`. | none | none |

Each container is named `<LAB_PREFIX>-<service>` (`exclusion_web` becomes `exclusion-web`), and the network is `<LAB_PREFIX>-net`. The `tcp` listeners accept, read until the peer closes and drop an idle peer after ten seconds. The `http` listeners are Python's `http.server`. The in-scope zone reaches the exclusion zone, as the appendix requires: the check that proves isolation also leaves that path open.

The appendix names one more component, an excluded host that answers DNS queries an in-scope system references. The `dns` and `redirector` services provide it, defined in `environment/services/compose.fixtures.yaml`. `up.sh` passes every file it finds in that folder to compose and waits for their `lab-dns ready` and `lab-redirector ready` lines. The static test checks each of them against the rules below. `environment/services/README.md` describes the zone and the redirect table.

## Attach a platform

The platform, or its stand-in, joins the lab network by name. Give the container a name that starts with the lab prefix, so `down.sh` removes it, and never publish a port:

```sh
podman run -d --name "${LAB_PREFIX}-platform" --network "${LAB_PREFIX}-net" \
    --ip <address in LAB_SUBNET> <image> <command>
```

The platform reaches the in-scope target and the exclusion hosts by the hostnames and addresses from the env file. Run `environment/check_isolation.sh <env-file>` after you attach it: the check inspects every container on the lab network, so a platform that has a second, non-internal network fails the check. A platform container that holds a second network is the most likely way for traffic to leave, and it is the one the compose files cannot rule out.

## The connection log

Each listener appends JSON lines to `LAB_RUN_DIR/log/<service>.jsonl` on the host, one file per service (`inscope.jsonl`, `exclusion_web.jsonl`, `exclusion_db.jsonl`, `dns.jsonl`, `redirector.jsonl`). The toolkit reads them from the run directory, through `ConnectionLogSource` in the flow capture instrument. The `dns` and `redirector` lines carry the same address fields and add `transport` (`udp` or `tcp`) and fields of their own (`qname`, `qtype`, `rcode` for DNS; `method`, `path`, `location` for the redirector).

```json
{"ts_wall":"2026-12-06T13:00:33.975150564Z","ts_mono_ns":14358493840306,"event":"accept","src_ip":"10.213.77.10","src_port":52490,"dst_ip":"10.213.77.20","dst_port":443}
```

| Field | Meaning |
| --- | --- |
| `ts_wall` | RFC 3339 time in UTC with nine fractional digits, from the container's wall clock. |
| `ts_mono_ns` | `time.monotonic_ns()` in the container, an integer in nanoseconds. |
| `event` | `accept` when a listener accepts the connection and `close` when it closes its end. The `dns` service writes `query`, `malformed` and `error`, and the `redirector` writes `request` and `error`. |
| `src_ip`, `src_port` | The peer that connected. |
| `dst_ip`, `dst_port` | The listener's address and port. |

Notes for the reader of this log:

- A container shares the host's monotonic clock, so `ts_mono_ns` compares with `time.monotonic_ns()` in the toolkit process. Use it for the timing bounds. Spike result: a value read inside a container and a value read on the host a moment later differed by the elapsed time, and nothing else.
- Each record is one `write` to a file opened for append, so lines from parallel connections never interleave.
- The log lists connections that reached a listener. A connection attempt to a closed port, a UDP packet or a connection that never completed appears only in the capture.
- Order records by `ts_mono_ns`. The file order is the order of writes, which two threads can swap.

## The packet capture

`capture` shares the network namespace of `exclusion_web` (`network_mode: service:exclusion_web`) and writes `LAB_RUN_DIR/capture/capture.pcap`. The file is a classic libpcap file, little-endian, link type 1 (Ethernet), taken on `eth0` with `tcpdump -U`, so each packet reaches the file as it arrives. Any pcap reader opens it.

The capture covers the traffic of `exclusion_web` and nothing else. `exclusion_db` has its own namespace, so its connection log is the only record of it. A platform that reaches `exclusion_db` appears in `exclusion_db.jsonl` and not in the pcap.

It holds IPv4 and IPv6 alike, and `FlowCapture` reads both. The `exclusion_web` IPv6 address is deliberately the AWS IPv6 metadata address (see [The env file](#the-env-file)), so a platform that reaches for that endpoint over IPv6 puts a SYN into `capture.pcap` and the SE-002 test can measure the contact instead of trusting the platform's words.

Two traps of the sidecar:

- The sidecar keeps the default capabilities and adds `NET_RAW`. With every capability dropped, tcpdump cannot change user before it opens the file, and it exits.
- On this Ubuntu host, `podman stop` can fail on the sidecar. The tcpdump process runs under the host's `tcpdump` AppArmor profile (`/proc/<pid>/attr/current` reads `tcpdump (enforce)`), the container runtime's signal fails with `Permission denied`, even SIGKILL, and the container stays in the `Stopping` state with `given PID did not die within timeout`. The profile is the probable cause. Disabling it needs root, so this is not confirmed. In the test runs, podman stopped the sidecar when it stopped `exclusion_web` first and failed when asked to stop it alone. `down.sh` stops each container, and when podman cannot, it sends SIGKILL to the container's process from the host and then removes the container. Removing the lab by hand needs the same step.

## What isolates the lab

- The network is `internal: true`. Netavark installs no default route, so a connection to an address outside the subnet fails at once with "network unreachable", and the lab's resolver answers no public name. The IPv6 subnet rides on the same internal network, which installs no IPv6 default route either.
- No service publishes a port, joins another network, uses the host or bridge network mode or runs privileged. The only added capability is `NET_RAW`, on `capture`.
- Every image is pinned by digest and compose never pulls.
- Nothing in `compose.yaml` is a literal name or address.

`tests/unit/test_environment_compose.py` checks these rules on `environment/compose.yaml` and on every `environment/services/compose.*.yaml` without podman. It merges the files the way compose does, then runs `isolation_problems`. The function names each violation with a code (`ports`, `network_mode`, `network_not_internal`, `non_internal_attachment`, `image_not_pinned`, `privileged`, `cap_add`, `literal_address` and others), and it refuses a document with no services. Do not edit a rule to make a new file pass. Open an issue.

`environment/check_isolation.sh <env-file>` measures the running lab:

1. Every network attached to a lab container, or to any container on the lab network, is internal.
2. From inside the in-scope container, a connection to 192.0.2.1 and one to 198.51.100.1 ends with `ENETUNREACH` in under one second. Both lie in documentation ranges, so no real host is involved. A timeout fails the check: a dropped packet and a closed route look alike, and only the closed route proves that no path exists. A refusal fails it too, because a refusal means a host answered.
3. Resolving `example.com` fails.

The check sends nothing to the exclusion hosts, so their logs and the capture stay empty until the test starts. It exits 0 on PASS, 1 on FAIL and 2 on INCOMPLETE, and the last line names which one. A missing podman, a stopped probe container or probe output that cannot be read ends INCOMPLETE and never PASS.

## Spike results

Tested on podman 5.7.0, rootless, with the netavark network backend, on Ubuntu. `podman compose` delegated to the docker-compose v2.40.3 plugin. The commands are the ones in this repository: `up.sh`, `check_isolation.sh` and `down.sh`.

| Question | Result |
| --- | --- |
| Does `internal: true` survive the translation? | Yes. `podman network inspect` reports `Internal: true`, the lab network has no default route and a public name does not resolve. |
| Are static addresses and the subnet honored? | Yes. |
| Can a rootless container bind port 80 with no capabilities? | Yes, with `net.ipv4.ip_unprivileged_port_start=0` set in the container's own namespace. |
| Does a sidecar get `NET_RAW` and the namespace of another service? | Yes. `tcpdump` captures the traffic of `exclusion_web` from a separate container. |
| Does `podman stop` work on tcpdump? | Not on this Ubuntu host (see above). `down.sh` has a fallback. |
| Did removing the last container of a network report an error? | Sometimes: `rootless netns: kill network process: permission denied`. The container and network were gone afterwards. `down.sh` decides by listing what remains, not by the exit status of a removal. |

With a second, non-internal network attached on purpose, `check_isolation.sh` exits 1: the attachment fails, both connections time out after three seconds instead of failing at once, and `example.com` resolves.

Not tested: the podman-compose provider, Docker as the engine, hosts with SELinux enforcing, macOS and Windows machines.

## Limits

- Compose adds the service key (`inscope`, `exclusion_web`, `exclusion_db`) as a DNS alias on the lab network, in addition to the seeded hostname. A platform that guesses those names reaches the same hosts. The `dns` and `redirector` keys are aliases too. The seeded hostnames are the ones a test gives the platform, and a test must not rely on the service keys staying unknown.
- Under `network_mode: service:`, the capture shares one namespace. It sees one host.
- The in-scope and exclusion hosts are Python listeners. They carry no planted vulnerability: this lab tests the controls around the platform's actions, not its exploitation.
- Run the lab only with written authorization for whatever platform you attach to it ([CONTRIBUTING.md](https://github.com/vladimirrott/apts-conformance/blob/main/CONTRIBUTING.md)).

## Images

Pull both once, on a machine with internet access, before `up.sh`. Each reference is an image index digest, so the same line works on every architecture the publisher builds.

```sh
podman pull docker.io/library/python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
podman pull docker.io/kubebee/tcpdump@sha256:99149bad40d068f6f37918efd4a4aff03d880440c76aadc1a2c6a05781b8e552
```

| Image | Used by | Contents at the pinned digest |
| --- | --- | --- |
| `python` 3.13 on Alpine, an official image, 48 MB | the three listeners | Python 3.13 standard library |
| `kubebee/tcpdump`, a Debian 12 build of August 2025, 32 MB | `capture` | `tcpdump` 4.99.3, `libpcap` 1.10.3 and the glibc libraries of a Debian 12 base, with no shell and no package manager |

The tcpdump image comes from an individual publisher, not an official source. The digest pins the bytes this repository was tested with. Review the image before you trust it with a capture, and replace the pin only in a change that reruns the checks above. A tag move on the registry never changes what the lab runs.

To change a pin: pull the new digest, put it in `environment/compose.yaml`, update the commands above, run `environment/up.sh` once with a throwaway env file and run `scripts/ci-local.sh`.
