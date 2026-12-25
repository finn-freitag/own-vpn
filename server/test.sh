#!/bin/sh
# End-to-end test of the server image, needs Docker:
#   ./test.sh [IMAGE]     without IMAGE, the image is built first
#
# "target" is only connected to the "inside" network and the client only to the
# "outside" network, so the client can reach it through the VPN and no other way.
set -eu
cd "$(dirname "$0")"

IMAGE=${1:-}
if [ -z "$IMAGE" ]; then
	IMAGE=own-vpn:test
	docker build -q -t "$IMAGE" . >/dev/null
fi

P=ownvpntest$$
cleanup() {
	docker rm -fv $P-server $P-target $P-client $P-client2 >/dev/null 2>&1 || true
	docker network rm $P-outside $P-inside >/dev/null 2>&1 || true
	docker volume rm $P-data >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

ok() { echo "ok   $*"; }
fail() {
	echo "FAIL $*"
	docker logs $P-server 2>&1 | tail -20
	exit 1
}
expect() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else fail "$d"; fi; }
refuse() { d=$1; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else ok "$d"; fi; }
vpn() { docker exec $P-server vpn "$@"; }

start_server() {
	# The same restrictions as in compose.yml
	docker create --name $P-server --network $P-outside --read-only --tmpfs /run \
		--cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SETGID --cap-add SETUID --security-opt no-new-privileges \
		--sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 \
		--sysctl net.ipv6.conf.default.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
		-v $P-data:/data -e VPN_HOST=$P-server -e VPN_CLIENTS=first -e VPN_HTTPS_PORT=8443 "$@" "$IMAGE" >/dev/null
	docker network connect $P-inside $P-server
	docker start $P-server >/dev/null
	wait_for_server
}
wait_for_server() {
	for _ in $(seq 50); do
		if docker exec $P-server ip -4 addr show wg0 2>/dev/null | grep -q 'inet ' &&
			docker logs $P-server 2>&1 | tail -1 | grep -q running; then return; fi
		sleep 0.2
	done
	fail "server starts"
}

start_client() {
	docker run -d --name "$1" --network $P-outside --no-healthcheck --cap-add NET_ADMIN \
		--sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
		--entrypoint sleep "$IMAGE" 600 >/dev/null
}
# Do by hand what wg-quick does, except for the default route: $1 container, $2 VPN client name
connect() {
	config=$(vpn show "$2")
	docker exec "$1" ip link del wg0 2>/dev/null || true
	docker exec "$1" ip link add wg0 type wireguard
	echo "$config" | grep -Ev '^(Address|DNS|MTU)' | docker exec -i "$1" wg setconf wg0 /dev/stdin
	for a in $(echo "$config" | sed -n 's/^Address = //p' | tr -d ','); do docker exec "$1" ip addr add "$a" dev wg0; done
	docker exec "$1" ip link set wg0 up
	docker exec "$1" ip route add "$TARGET/32" dev wg0
	docker exec "$1" ip route add 10.71.0.0/24 dev wg0
	docker exec "$1" ip route add 169.254.0.0/16 dev wg0
	docker exec "$1" ip -6 route add "$PREFIX::/64" dev wg0
}
fetch() { docker exec "$1" wget -qO- -T 3 "http://$TARGET:8000/"; }

docker network create $P-outside >/dev/null
docker network create --internal $P-inside >/dev/null
# A tiny web server
docker run -d --name $P-target --network $P-inside --no-healthcheck --entrypoint nc "$IMAGE" \
	-lk -p 8000 -e sh -c 'while read -r l && [ "${#l}" -gt 1 ]; do :; done; printf "HTTP/1.0 200 OK\r\n\r\nhello\n"' >/dev/null
TARGET=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $P-target)

refuse "refuses to start without VPN_HOST" docker run --rm --cap-add NET_ADMIN "$IMAGE"

start_server
ok "server starts"
PREFIX=$(docker exec $P-server cat /data/ipv6-prefix)
start_client $P-client
start_client $P-client2

refuse "target is unreachable without VPN" fetch $P-client
connect $P-client first
expect "client from VPN_CLIENTS reaches the target through the VPN" fetch $P-client
expect "IPv6 works inside the tunnel" docker exec $P-client ping -c1 -W3 "$PREFIX::1"

vpn add second >/dev/null 2>&1
connect $P-client2 second
expect "client added at runtime can connect" fetch $P-client2
expect "first client is still connected" fetch $P-client
refuse "clients cannot reach each other" docker exec $P-client ping -c1 -W2 10.71.0.3
docker exec $P-server ip addr add 169.254.169.254/32 dev lo
docker exec $P-server ip route add 169.254.170.2/32 via "$TARGET"
docker exec $P-client ping -c1 -W1 169.254.170.2 >/dev/null 2>&1 || true
expect "all known cloud metadata addresses are blocked" sh -c \
	"docker exec $P-server iptables -S OWNVPN | grep -q -- '-d 100.100.100.200/32 -j DROP' && docker exec $P-server ip6tables -S OWNVPN | grep -q -- '-d fd00:ec2::254/128 -j DROP'"
expect "cloud metadata addresses are blocked" sh -c \
	"docker exec $P-server iptables -nvxL OWNVPN | awk '/169.254.0.0/ && \$1 > 0 { found = 1 } END { exit !found }'"

url=$(vpn show first | sed -n 's/^# Fallback = //p')
expect "the configuration contains the address for HTTPS" sh -c "echo '$url' | grep -Eq '^https://$P-server:8443/[0-9a-f]{32}$'"
# Prints the status code. $1 path, further arguments are headers
https() {
	p=$1; shift
	{
		printf 'GET /%s HTTP/1.1\r\nHost: x\r\n' "$p"
		for h; do printf '%s\r\n' "$h"; done
		printf '\r\n'
		sleep 2
	} | docker exec -i $P-client timeout 4 openssl s_client -quiet -connect $P-server:8443 2>/dev/null | sed -n '1s/.* \([0-9][0-9][0-9]\) .*/\1/p'
}
websocket() { https "$1" 'Connection: Upgrade' 'Upgrade: websocket' 'Sec-WebSocket-Version: 13' 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=='; }
docker exec -u 0 $P-client apk add -q --no-cache openssl >/dev/null
[ "$(websocket "${url##*/}")" = 101 ] || fail "accepts connections over HTTPS"
ok "accepts connections over HTTPS"
[ "$(websocket wrong)$(https "${url##*/}")$(https '')" = 404404404 ] || fail "looks like an empty website to others"
ok "looks like an empty website to others"

status=$(docker exec $P-server sh -c 'cat /proc/$(pidof vpn-https)/status')
expect "the program for HTTPS has no rights" sh -c "echo '$status' | grep -q '^Uid:.*65534.*65534' && echo '$status' | grep -q '^CapEff:.*0000000000000000'"
old=${url##*/}
url=$(vpn renew-https 2>/dev/null)
[ "$(websocket "$old")$(websocket "${url##*/}")" = 404101 ] || fail "the secret for HTTPS can be renewed"
ok "the secret for HTTPS can be renewed"

refuse "duplicate names are rejected" vpn add second
refuse "path-like names are rejected" vpn add ../evil
refuse "invalid public keys are rejected" vpn add third not-a-key
KEY=$(docker exec $P-client sh -c 'wg genkey | wg pubkey')
expect "a client can bring its own key" vpn add third "$KEY"
refuse "its private key is not on the server" docker exec $P-server test -e /data/clients/third/private.key
expect "QR code is shown" vpn qr first
expect "list shows the clients" sh -c "docker exec $P-server vpn list | grep -q '^second .* ago'"

vpn remove second 2>/dev/null
refuse "a removed client loses access" fetch $P-client2

before=$(vpn show first)
docker restart -t 5 $P-server >/dev/null
wait_for_server
[ "$before" = "$(vpn show first)" ] || fail "configuration survives a restart"
ok "configuration survives a restart"
connect $P-client first
expect "client reconnects after a restart" fetch $P-client

docker rm -f $P-server >/dev/null
start_server -e VPN_CLIENT_TO_CLIENT=true
vpn add second >/dev/null 2>&1
connect $P-client first
connect $P-client2 second
expect "VPN_CLIENT_TO_CLIENT connects clients" sh -c \
	"docker exec $P-client ping -c3 -W2 $(vpn show second | sed -n 's/^Address = \([0-9.]*\).*/\1/p')"

start=$(date +%s)
docker stop -t 10 $P-server >/dev/null
[ $(($(date +%s) - start)) -lt 5 ] || fail "server stops quickly"
ok "server stops quickly"
echo "all tests passed"
