#!/bin/sh
# wgroster concentrator agent (tracking-only friendly).
#
# It does two things, both driven from the concentrator — the portal never
# connects to this host and never has write access to WireGuard:
#   1. push:      send "wg show <iface> dump" to the portal (status/monitoring)
#   2. reconcile: pull the expected peer list and apply it locally with
#                 "wg syncconf" (add/update/remove peers so the hub matches
#                 the portal)
#
# Configure via environment (e.g. in the systemd unit):
#   WG_PORTAL_URL    base URL, e.g. https://wgroster.example.com
#   WG_ENDPOINT_ID   this endpoint's id in the portal
#   WG_TOKEN         the endpoint upload token
#   WG_IFACE         WireGuard interface (default: wg0)
#   WG_RECONCILE     "1" to apply expected peers locally (default: 0 = push only)
#   WG_PEER_CIDRS    optional, with WG_RECONCILE=1: the VPN pool(s), e.g.
#                    "10.0.0.0/16" (IPv4, comma or space separated). Every peer
#                    address must fall inside, or the list is not applied.
set -eu

: "${WG_IFACE:=wg0}"
: "${WG_RECONCILE:=0}"
: "${WG_PORTAL_URL:?set WG_PORTAL_URL}"
: "${WG_ENDPOINT_ID:?set WG_ENDPOINT_ID}"
: "${WG_TOKEN:?set WG_TOKEN}"

api="$WG_PORTAL_URL/api/endpoints/$WG_ENDPOINT_ID"
auth="Authorization: Bearer $WG_TOKEN"

# 1. Push current status. --retry rides out short network blips so transient
# outages don't fail the run (and, under cron, don't trigger mail).
#
# The dump holds secrets the portal has no use for: the interface's private key
# (first field of the first line) and each peer's preshared key (second field
# of the peer lines). Mask both before anything leaves this host; the portal
# only needs to know whether a peer has a preshared key, which "(hidden)" still
# says ("(none)" is kept as is).
wg show "$WG_IFACE" dump |
    awk 'BEGIN { FS = OFS = "\t" }
         NR == 1 { $1 = "(hidden)"; print; next }
         { if ($2 != "(none)") $2 = "(hidden)"; print }' |
    curl -fsS --retry 3 --retry-connrefused \
        --retry-delay 5 --max-time 30 -H "$auth" --data-binary @- "$api/status"

# 2. Optionally reconcile peers to match the portal's source of truth.
#
# "format=wg" already returns a peer-only file in "wg setconf" syntax, which is
# exactly what syncconf consumes. syncconf applies the whole peer set in one
# call — it adds new peers, updates AllowedIPs and removes peers that are no
# longer expected, while leaving established sessions of unchanged peers alone
# (unlike setconf, which tears them down). The [Interface] section is
# deliberately not part of this: the portal knows neither the private key nor
# the routes, and address/MTU changes need a wg-quick restart anyway.
#
# The list carries the PresharedKey of every peer that has one, which is how
# the hub learns about new and rotated keys: without WG_RECONCILE=1 they are
# never applied here, and the tunnels of migrated machines stop working. The
# file holds secrets, so it is created private (mktemp makes it 0600).
if [ "$WG_RECONCILE" = "1" ]; then
    peers="$(mktemp)"
    trap 'rm -f "$peers"' EXIT

    curl -fsS --retry 3 --retry-connrefused --retry-delay 5 --max-time 30 \
        -H "$auth" "$api/expected-peers?format=wg" > "$peers"

    # syncconf removes every peer that is not listed, so a response cut short
    # (an empty body, a proxy error page served with 200, a dropped connection)
    # must never reach it. The portal ends the list with a trailer carrying the
    # peer count: apply the file only when the trailer is there and matches the
    # [Peer] sections actually received. That also lets a list that is really
    # empty through, so removing the last machine of a hub takes effect.
    expected="$(tail -n 1 "$peers" |
        sed -n 's/^# end of wgroster peer list: \([0-9][0-9]*\) peer(s)$/\1/p')"
    if [ -z "$expected" ]; then
        echo "wgroster-agent: peer list has no end marker (truncated response," \
            "or a portal older than this agent); leaving $WG_IFACE untouched" >&2
        exit 1
    fi
    received="$(grep -c '^\[Peer\]$' "$peers" || true)"
    if [ "$received" != "$expected" ]; then
        echo "wgroster-agent: peer list announces $expected peer(s) but holds" \
            "$received; leaving $WG_IFACE untouched" >&2
        exit 1
    fi

    # The portal decides who is a peer; it must not be able to decide what the
    # hub routes. A compromised portal (or anything in the way that holds the
    # token) could otherwise hand out 0.0.0.0/0 or a subnet to a key of its
    # own, or a colleague's address. So, before syncconf: only the lines the
    # portal emits, one AllowedIPs per peer, each a host route (/32 or /128),
    # no address twice, and — with WG_PEER_CIDRS — every IPv4 address inside
    # the VPN pool. Plain POSIX awk, no interval expressions (older mawk).
    if ! awk -v cidrs="${WG_PEER_CIDRS:-}" '
        function fail(msg) {
            printf "wgroster-agent: peer list line %d: %s; leaving the interface untouched\n", NR, msg > "/dev/stderr"
            bad = 1
            exit 1
        }
        function ip4(a,   p, i) {
            if (split(a, p, ".") != 4) return -1
            for (i = 1; i <= 4; i++)
                if (p[i] !~ /^[0-9]+$/ || p[i] + 0 > 255) return -1
            return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4]
        }
        BEGIN {
            m = split(cidrs, list, /[ ,]+/)
            for (i = 1; i <= m; i++) {
                if (list[i] == "") continue
                if (split(list[i], c, "/") != 2 || (base = ip4(c[1])) < 0 || c[2] !~ /^[0-9]+$/ || c[2] + 0 > 32) {
                    printf "wgroster-agent: invalid WG_PEER_CIDRS entry %s\n", list[i] > "/dev/stderr"
                    bad = 1
                    exit 1
                }
                size = 2 ^ (32 - c[2])
                n++
                lo[n] = base - base % size
                hi[n] = lo[n] + size - 1
            }
        }
        /^$/ || /^#/ { next }
        /^\[Peer\]$/ {
            if (inpeer && !routed) fail("peer without AllowedIPs")
            inpeer = 1
            routed = 0
            next
        }
        /^(PublicKey|PresharedKey) = / {
            if (!inpeer) fail("key outside a [Peer] section")
            k = substr($0, index($0, "= ") + 2)
            if (length(k) != 44 || k !~ /^[A-Za-z0-9+\/]+=$/) fail("malformed key")
            next
        }
        /^AllowedIPs = / {
            if (!inpeer) fail("AllowedIPs outside a [Peer] section")
            if (routed) fail("second AllowedIPs line in one peer")
            routed = 1
            v = substr($0, 14)
            if (v ~ /,/) fail("more than one route for one peer: " v)
            if (v ~ /:/) {
                if (v !~ /^[0-9A-Fa-f:.]+\/128$/) fail("not an IPv6 host route: " v)
            } else {
                if (v !~ /\/32$/ || (a = ip4(substr(v, 1, length(v) - 3))) < 0) fail("not an IPv4 host route: " v)
                if (n > 0) {
                    inside = 0
                    for (i = 1; i <= n; i++) if (a >= lo[i] && a <= hi[i]) inside = 1
                    if (!inside) fail("outside WG_PEER_CIDRS: " v)
                }
            }
            if (v in used) fail("same address for two peers: " v)
            used[v] = 1
            next
        }
        { fail("unexpected line: " $0) }
        END {
            if (bad) exit 1
            if (inpeer && !routed) fail("peer without AllowedIPs")
        }
    ' "$peers"; then
        exit 1
    fi

    wg syncconf "$WG_IFACE" "$peers"
fi
