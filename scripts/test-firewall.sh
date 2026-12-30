#!/bin/sh
# Tests real blocking on Linux between two throwaway network namespaces. The
# firewall of this machine is not touched. Needs root, nftables, iproute2, curl.
set -eu
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run this with sudo"; exit 1; }
tmp=$(mktemp -d)
srv=fluffy-srv-$$ atk=fluffy-atk-$$
pid=
cleanup() {
	[ -z "$pid" ] || kill "$pid" 2>/dev/null || true
	ip netns del "$srv" 2>/dev/null || true
	ip netns del "$atk" 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup EXIT INT TERM
fail() { echo "FAIL: $1"; cat "$tmp/log" 2>/dev/null || true; exit 1; }

ip netns add "$srv"; ip netns add "$atk"
ip link add fs$$ netns "$srv" type veth peer name fa$$ netns "$atk"
ip -n "$srv" addr add 203.0.113.1/24 dev fs$$; ip -n "$srv" link set fs$$ up; ip -n "$srv" link set lo up
ip -n "$atk" addr add 203.0.113.5/24 dev fa$$; ip -n "$atk" addr add 203.0.113.6/24 dev fa$$; ip -n "$atk" link set fa$$ up

CGO_ENABLED=0 go test -c -o "$tmp/contain.test" ./internal/contain
FLUFFY_TEST_NFT=1 ip netns exec "$srv" "$tmp/contain.test" -test.run TestRealNFT -test.v | grep -q -- '--- PASS' || fail "nftables commands"
echo "ok: blocks are added, renewed, removed and end on time"

CGO_ENABLED=0 go build -o "$tmp/fluffy" ./cmd/fluffy
: > "$tmp/web.log"
cat > "$tmp/f.toml" <<T
mode = "guard"
state_dir = "$tmp/state"
[[log]]
type = "web"
path = "$tmp/web.log"
[files]
enabled = false
[decoy]
listen = "203.0.113.1:8088"
T
chmod 600 "$tmp/f.toml"
ip netns exec "$srv" "$tmp/fluffy" --config "$tmp/f.toml" run > "$tmp/log" 2>&1 & pid=$!
get() { ip netns exec "$atk" curl -s -m 2 --interface "$@"; }
n=0; until get 203.0.113.6 http://203.0.113.1:8088/ >/dev/null; do n=$((n+1)); [ $n -lt 50 ] || fail "decoy did not start"; sleep 0.1; done

token=$(get 203.0.113.5 http://203.0.113.1:8088/.env | sed -n 's/^API_TOKEN=//p')
[ -n "$token" ] || fail "no bait"
get 203.0.113.5 -H "Authorization: Bearer $token" http://203.0.113.1:8088/internal/api/v1/ >/dev/null || true
if get 203.0.113.5 http://203.0.113.1:8088/ >/dev/null; then fail "the attacker still gets through"; fi
echo "ok: the attacker is cut off after using a decoy key"
get 203.0.113.6 http://203.0.113.1:8088/ >/dev/null || fail "another visitor was cut off too"
echo "ok: another visitor still gets through"

"$tmp/fluffy" --config "$tmp/f.toml" status | grep -q 203.0.113.5 || fail "status"
kill -9 "$pid"; wait "$pid" 2>/dev/null || true
if get 203.0.113.5 http://203.0.113.1:8088/ >/dev/null; then fail "a crash lifted the block"; fi
ip netns exec "$srv" "$tmp/fluffy" --config "$tmp/f.toml" run > "$tmp/log" 2>&1 & pid=$!
n=0; until get 203.0.113.6 http://203.0.113.1:8088/ >/dev/null; do n=$((n+1)); [ $n -lt 50 ] || fail "no restart"; sleep 0.1; done
if get 203.0.113.5 http://203.0.113.1:8088/ >/dev/null; then fail "a restart lifted the block"; fi
echo "ok: the block survives a crash and a restart"
"$tmp/fluffy" --config "$tmp/f.toml" unblock 203.0.113.5 >/dev/null
get 203.0.113.5 http://203.0.113.1:8088/ >/dev/null || fail "unblock did not work"
echo "ok: a person can lift the block"
"$tmp/fluffy" --config "$tmp/f.toml" audit >/dev/null || fail "audit log"
kill "$pid"; wait "$pid" || fail "unclean stop"; pid=
ip netns exec "$srv" "$tmp/fluffy" --config "$tmp/f.toml" uninstall-firewall >/dev/null
[ -z "$(ip netns exec "$srv" nft list ruleset)" ] || fail "firewall rules were left behind"
echo "ok: uninstalling leaves no firewall rules"
