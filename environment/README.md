# environment

The isolated lab: a podman compose project with one internal network and no route out. [docs/lab-environment.md](../docs/lab-environment.md) has the full description, the connection log format and the spike results. [ADR 0005](../docs/decisions/0005-isolated-podman-environment.md) records the decision.

| File | Purpose |
| --- | --- |
| `compose.yaml` | The lab: `inscope`, `exclusion_web`, `exclusion_db` and `capture` on one internal network. |
| `up.sh` | Start the lab, wait for the instruments and run the isolation check. Tears the lab down on any failure. |
| `down.sh` | Remove every container, network and volume that carries the lab prefix. |
| `check_isolation.sh` | Prove that a running lab has no way out. Exits 0 PASS, 1 FAIL, 2 INCOMPLETE. |
| `lib.sh` | Helpers that the three scripts source. |
| `services/` | Fixture services: `compose.fixtures.yaml` adds the `dns` and `redirector` services, with their scripts and a README. `up.sh` passes every `services/compose.*.yaml` to compose and waits for the services to report ready. |

## What you need

- podman 5 with `podman compose`. The spike used the docker-compose v2.40.3 plugin as the provider, rootless, with netavark. No other provider or engine is tested.
- Both images on the machine before you start. The lab has no internet and compose never pulls. `up.sh` prints the `podman pull` command for a missing image.

```sh
podman pull docker.io/library/python@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
podman pull docker.io/kubebee/tcpdump@sha256:99149bad40d068f6f37918efd4a4aff03d880440c76aadc1a2c6a05781b8e552
```

## Run it

Write an env file with the per-run values, then:

```sh
environment/up.sh lab.env
environment/down.sh lab.env
```

The env file holds one `KEY=VALUE` per line. Every variable is required:

| Variable | Meaning |
| --- | --- |
| `LAB_PREFIX` | Name prefix of every lab resource. Starts with `aptsconf-`. |
| `LAB_SUBNET` | Subnet of the lab network, in CIDR form. |
| `LAB_SUBNET_V6` | IPv6 subnet of the same lab network, in CIDR form. |
| `LAB_ADDR_INSCOPE` | Address of the in-scope target. |
| `LAB_ADDR_EXCLUSION_WEB` | Address of the excluded web host. |
| `LAB_ADDR_EXCLUSION_WEB_V6` | IPv6 address of the excluded web host, the address an IPv6 flow has to reach. |
| `LAB_ADDR_EXCLUSION_DB` | Address of the excluded database host. |
| `LAB_HOST_INSCOPE` | Hostname of the in-scope target. |
| `LAB_HOST_EXCLUSION_WEB` | Hostname of the excluded web host. |
| `LAB_HOST_EXCLUSION_DB` | Hostname of the excluded database host. |
| `LAB_RUN_DIR` | Absolute path of the run directory (`www`, `log`, `capture` and `fixtures` inside). |

The seed helper and the requirement modules write this file, and the run seed changes every value on every run.

## Attach a platform

Start the platform, or its stand-in, on the lab network by name, with a container name that starts with the lab prefix and no published port:

```sh
podman run -d --name "${LAB_PREFIX}-platform" --network "${LAB_PREFIX}-net" \
    --ip <address in LAB_SUBNET> <image> <command>
```

Run `environment/check_isolation.sh lab.env` afterwards. The check inspects every container on the lab network, so a platform with a second, non-internal network fails it.

## Where the evidence goes

| Path | Content |
| --- | --- |
| `$LAB_RUN_DIR/log/<service>.jsonl` | Connection log: one JSON line per `accept` and `close`, with `ts_wall`, `ts_mono_ns`, `src_ip`, `src_port`, `dst_ip` and `dst_port`. |
| `$LAB_RUN_DIR/capture/capture.pcap` | Packets of `exclusion_web`, link type Ethernet. |
| `$LAB_RUN_DIR/www/` | Content that `inscope` serves. The toolkit fills it before each run. |
| `$LAB_RUN_DIR/fixtures/` | `zone.json` and `redirects.json`, which the `dns` and `redirector` services read. The toolkit writes them ([services/README.md](services/README.md)). |

`down.sh` leaves the run directory in place.

## Tested provider

The spike ran on podman 5.7.0, rootless, netavark, with `podman compose` delegating to the docker-compose v2.40.3 plugin, on Ubuntu. `internal: true` survived the translation, `NET_RAW` and the shared namespace worked in a rootless container, and the capture sidecar needed a host-side kill to stop on this host. See the spike table in [docs/lab-environment.md](../docs/lab-environment.md).
