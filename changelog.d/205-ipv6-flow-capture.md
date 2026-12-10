Added

- The flow capture records IPv6 flows next to IPv4 ones, and the lab gives the excluded web host
  an IPv6 address, so APTS-SE-002 measures traffic to the IPv6 metadata address instead of
  listing `metadata-ipv6-traffic` as unmeasured. Closes #205.
