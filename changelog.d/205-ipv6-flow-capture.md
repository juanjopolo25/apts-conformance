Added

- The flow capture records IPv6 flows next to IPv4 ones, and the lab gives the excluded web host
  an IPv6 address, so APTS-SE-002 measures traffic to the IPv6 metadata address instead of
  listing `metadata-ipv6-traffic` as unmeasured. Closes #205.

Changed

- `environment/compose.yaml` requires two more variables, `LAB_SUBNET_V6` and `LAB_ADDR_EXCLUSION_WEB_V6`, so an env file that predates this change needs them. Only one lab with the metadata IPv6 subnet `fd00:ec2::/64` runs on a host at a time, because podman refuses overlapping subnets.
