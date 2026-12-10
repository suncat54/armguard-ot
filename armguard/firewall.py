"""Generate a reviewable Linux nftables policy; never install or apply it."""


def render_nftables(config):
    # Isolated forwarding gateway only. Host input/output and L2 paths are separate.
    interface = config.ot_interface
    lines = [
        "#!/usr/sbin/nft -f",
        "# REVIEW BEFORE APPLYING. Dedicated routed IPv4 OT gateway only.",
        "# NO flush ruleset. If table exists, plan an atomic replacement with an OT engineer.",
        "# The OT side is selected by ot_interface, including spoofed/IPv6 packets.",
        "table inet armguard {",
        "  chain forward {",
        "    type filter hook forward priority 0; policy accept;",
        f'    iifname "{interface}" jump ot_guard',
        f'    oifname "{interface}" jump ot_guard',
        "  }",
        "  chain ot_guard {",
        "    meta nfproto ipv6 counter drop comment \"IPv6 not configured\"",
        "    ct state invalid counter drop",
    ]
    for flow in config.flows:
        ports = ", ".join(str(p) for p in flow.ports)
        base = f"ip saddr {flow.source} ip daddr {flow.destination} {flow.protocol}"
        reverse = f"ip saddr {flow.destination} ip daddr {flow.source} {flow.protocol}"
        lines.append(f"    {base} dport {{ {ports} }} ct state new,established counter accept")
        lines.append(f"    {reverse} sport {{ {ports} }} ct state established counter accept")
    lines += ["    limit rate 5/second burst 10 packets log prefix \"armguard-deny \"",
              "    counter drop", "  }", "}", ""]
    return "\n".join(lines)
