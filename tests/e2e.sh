#!/bin/sh
# e2e sniq, запуск от root на Linux:
#   tests/e2e.sh            мост с veth, свой трафик, транзит, метка, SIGHUP, снапшот
#   tests/e2e.sh loopback   только свой трафик на lo, для тесных систем
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SNIQ=${SNIQ:-$ROOT/build/sniq}
PKTGEN=${PKTGEN:-$ROOT/build/tools/pktgen}
LISTEN=${LISTEN:-127.0.0.1:18096}
MODE=${1:-full}
BR=br-sniq0
BRPORT=veth-sniq0
PEER=veth-sniq1
DUMMY=sniq-dummy
WORK=$(mktemp -d /tmp/sniq-e2e.XXXXXX)
CONF=$WORK/sniq.json
STATE=$WORK/state
PID=""
TOKEN=""
OK=0
FAILED=0
DAEMON_ARGS=""
FWD_SAVED=""
IPT=""
API_IP=192.0.2.10

say() { echo "== $*"; }
ok() { OK=$((OK + 1)); echo "   ok: $*"; }
bad() { FAILED=$((FAILED + 1)); echo "   FAIL: $*"; }
check() {
	_desc=$1
	shift
	if "$@" >/dev/null 2>&1; then ok "$_desc"; else bad "$_desc"; fi
}
client() { "$SNIQ" --listen "$LISTEN" ${TOKEN:+--token "$TOKEN"} "$@"; }
pkt() { "$PKTGEN" "$@"; }
ips() { client ips "$1"; }
sources() { client stats | sed -n 's/.*"sources":"\([^"]*\)".*/\1/p'; }
has_word() { case ",$1," in *",$2,"*) return 0 ;; esac; return 1; }
row_has() {
	_l=$(client query "$1" | sed -n '2p')
	case $_l in *" $2 "*" $3 "*) return 0 ;; esac
	return 1
}
hits_are() { client query "$1" | sed -n '2p' | grep -E "hits $2$"; }
cidr_is() { client ips "$1" --cidr | grep -qx "$2"; }
reverse_has() { client reverse "$1" | grep -q "$2"; }
sub_has() { client ips "$1" --sub | grep -qx "$2"; }
conf_has() { client config | grep -q "$1"; }
# таблица наполняется асинхронно: положительное ждём, отрицательное выдерживаем паузу
# busybox sleep дробных не знает: сперва быстрые попытки, затем по секунде
wait_name() {
	_i=0
	while [ $_i -lt 200 ]; do
		[ -n "$(ips "$1")" ] && return 0
		[ $_i -gt 30 ] && sleep 1
		_i=$((_i + 1))
	done
	return 1
}
settle() { sleep 1; }
ips_is() {
	_name=$1
	shift
	if wait_name "$_name"; then
		_got=$(ips "$_name" | tr '\n' ' ')
		_got=${_got% }
		_want="$*"
		if [ "$_got" = "$_want" ]; then ok "$_name -> [$_want]"; else bad "$_name: got [$_got], want [$_want]"; fi
	else
		bad "$_name is not in the table"
	fi
}
absent() {
	if [ -z "$(ips "$1")" ]; then ok "$1 is absent"; else bad "$1: unexpected [$(ips "$1" | tr '\n' ' ')]"; fi
}

write_conf() {
	cat >"$CONF" <<EOF
{
  "ports": { "tls": [$1], "quic": [443], "http": [80] },
  "table": { "max_names": 200, "max_entries": 400, "refresh": 1 }
}
EOF
}

start_daemon() {
	"$SNIQ" -c "$CONF" --listen "$LISTEN" --local-dst --state "$STATE" -v -t ${TOKEN:+--token "$TOKEN"} $DAEMON_ARGS "$@" >"$WORK/daemon.log" 2>&1 &
	PID=$!
	_i=0
	while [ $_i -lt 50 ]; do
		client stats >/dev/null 2>&1 && return 0
		_i=$((_i + 1))
		sleep 1
	done
	bad "daemon did not start"
	cat "$WORK/daemon.log"
	exit 1
}
stop_daemon() {
	kill "$PID" 2>/dev/null
	wait "$PID" 2>/dev/null
	PID=""
}

cleanup() {
	[ -n "$PID" ] && kill "$PID" 2>/dev/null
	[ -n "$IPT" ] && iptables -D FORWARD -i "$BR" -o "$DUMMY" -j ACCEPT 2>/dev/null
	[ -n "$FWD_SAVED" ] && sysctl -qw net.ipv4.ip_forward="$FWD_SAVED" 2>/dev/null
	ip link del "$DUMMY" 2>/dev/null
	ip link del "$BR" 2>/dev/null
	ip link del "$PEER" 2>/dev/null
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

setup_net() {
	# пакеты теста уходят в dummy, а не в настоящую сеть
	ip link add "$DUMMY" type dummy
	ip link set "$DUMMY" up
	ip route replace 192.0.2.0/24 dev "$DUMMY"
	ip -6 route replace 2001:db8::/64 dev "$DUMMY" 2>/dev/null
	ip link add "$BRPORT" type veth peer name "$PEER"
	ip link set "$PEER" up
	ip link add "$BR" type bridge
	ip link set "$BRPORT" master "$BR"
	ip link set "$BRPORT" up
	ip link set "$BR" up
	# адрес из приватного диапазона, иначе автодетект мост не узнает
	ip addr add 10.254.254.1/30 dev "$BR"
	# strict rp_filter на мосту отбросил бы транзит
	sysctl -qw "net.ipv4.conf.$BR.rp_filter=0" 2>/dev/null
}

lan() {
	pkt --if "$PEER" --to "$BR" "$@"
}

own() {
	pkt --if lo --src 127.0.0.1 --dst 127.0.0.1 --synack "$@"
}

test_lan() {
	say "LAN через мост"
	lan --dst 192.0.2.10 --name lan-tls.example.com tls
	ips_is lan-tls.example.com 192.0.2.10
	check "lan-tls is tls from lan" row_has lan-tls.example.com tls lan
	lan --dst 192.0.2.11 --name lan-split.example.com --sport 41000 --synack --segments 200-400,0-100,400-,100-200 tls
	ips_is lan-split.example.com 192.0.2.11
	lan --dst 192.0.2.11 --name lan-mid.example.com --sport 41001 --no-syn --segments 300-,100-300,0-100 tls
	ips_is lan-mid.example.com 192.0.2.11
	lan --dst 192.0.2.12 --name lan-http.example.com http
	ips_is lan-http.example.com 192.0.2.12
	check "lan-http is http from lan" row_has lan-http.example.com http lan
	lan --dst 192.0.2.20 --name lan-quic.example.com --shift 2 quic
	ips_is lan-quic.example.com 192.0.2.20
	echo "   quic counters: $(client stats | grep -o '\"quic\":{[^}]*}')"
	check "lan-quic is quic from lan" row_has lan-quic.example.com quic lan
	lan --dst 2001:db8::20 --name lan-six.example.com tls
	ips_is lan-six.example.com 2001:db8::20
	lan --dst 192.0.2.30 --name lan-vlan.example.com --vlan 100 tls
	ips_is lan-vlan.example.com 192.0.2.30
	lan --dst 192.0.2.10 --name lan-other.example.com --dport 8443 tls
	settle
	absent lan-other.example.com
	lan --dst 192.0.2.31 --name lan-hits.example.com --count 3 tls
	ips_is lan-hits.example.com 192.0.2.31
	check "three connections, three hits" hits_are lan-hits.example.com 3
}

test_own() {
	say "собственный трафик роутера"
	own --name own-tls.example.com --sport 40100 tls
	ips_is own-tls.example.com 127.0.0.1
	check "own-tls is from router" row_has own-tls.example.com tls router
	own --name own-http.example.com --sport 40102 http
	ips_is own-http.example.com 127.0.0.1
	own --name own-quic.example.com --shift 1 quic
	ips_is own-quic.example.com 127.0.0.1
	own --name own-mark1.example.com --sport 40103 --mark 0x1 tls
	ips_is own-mark1.example.com 127.0.0.1
	# пакет с меткой nfqws2 отбрасывается в ядре
	own --name own-marked.example.com --sport 40104 --mark 0x40000000 tls
	own --name own-marked2.example.com --sport 40105 --mark 0x4d616797 tls
	settle
	absent own-marked.example.com
	absent own-marked2.example.com
}

test_events() {
	say "поток событий"
	"$SNIQ" --listen "$LISTEN" events >"$WORK/events.ndjson" 2>/dev/null &
	_ev=$!
	sleep 1
	own --name ev-tls.example.com --sport 43000 tls
	# клиенту нужно время получить событие, файл пишется построчно
	sleep 2
	kill $_ev 2>/dev/null
	wait $_ev 2>/dev/null
	check "events start with hello" grep -q '"type":"hello"' "$WORK/events.ndjson"
	check "events carry the new name" grep -q '"name":"ev-tls.example.com"' "$WORK/events.ndjson"
	check "events carry origin" grep -q '"origin":"router"' "$WORK/events.ndjson"
}

test_transit() {
	say "транзит клиента читается второй раз и отбрасывается"
	FWD_SAVED=$(sysctl -n net.ipv4.ip_forward)
	sysctl -qw net.ipv4.ip_forward=1
	# свои правила фильтра машины не должны мешать пробному потоку
	iptables -I FORWARD 1 -i "$BR" -o "$DUMMY" -j ACCEPT 2>/dev/null && IPT=1
	lan --dst 192.0.2.40 --name transit.example.com --synack tls
	ips_is transit.example.com 192.0.2.40
	check "transit stays lan" row_has transit.example.com tls lan
	settle
	_dups=$(client stats | sed -n 's/.*"transit_duplicates":\([0-9]*\).*/\1/p')
	case $_dups in ''|0) bad "transit_duplicates is [$_dups], want 1 or more" ;; *) ok "transit_duplicates=$_dups" ;; esac
	check "transit counted once" hits_are transit.example.com 1
	iptables -D FORWARD -i "$BR" -o "$DUMMY" -j ACCEPT 2>/dev/null
	IPT=""
	sysctl -qw net.ipv4.ip_forward="$FWD_SAVED" 2>/dev/null
	FWD_SAVED=""
}

test_reload() {
	say "SIGHUP добавляет порт"
	any --dport 8443 --name reload-port.example.com --sport 44000 tls
	settle
	absent reload-port.example.com
	write_conf "443, 8443"
	kill -HUP "$PID"
	_i=0
	while [ $_i -lt 40 ]; do
		conf_has 8443 && break
		_i=$((_i + 1))
		sleep 1
	done
	check "config shows port 8443" conf_has 8443
	any --dport 8443 --name reload-done.example.com --sport 44001 tls
	ips_is reload-done.example.com "$ANY_IP"
	write_conf "443"
	kill -HUP "$PID"
}

test_api() {
	say "API"
	any --name api-tls.example.com --sport 46000 tls
	ips_is api-tls.example.com "$ANY_IP"
	check "ips in cidr form" cidr_is api-tls.example.com "$ANY_IP/32"
	check "reverse lookup" reverse_has "$ANY_IP" api-tls.example.com
	check "subdomains" sub_has example.com "$ANY_IP"
	_names=$(client dump | grep -o '"name":"[^"]*"' | sort -u | wc -l)
	[ "$_names" -ge 6 ] && ok "dump lists $_names names" || bad "dump lists only $_names names"
	check "clear" sh -c "'$SNIQ' --listen '$LISTEN' clear | grep -q ok"
	settle
	absent api-tls.example.com
	any --name snap-tls.example.com --sport 45000 tls
	ips_is snap-tls.example.com "$ANY_IP"
}

test_snapshot() {
	say "снапшот"
	stop_daemon
	check "state file written" test -s "$STATE"
	start_daemon
	ips_is snap-tls.example.com "$ANY_IP"
}

test_token() {
	say "токен"
	stop_daemon
	TOKEN=e2e-token
	start_daemon
	if command -v curl >/dev/null 2>&1; then
		_code=$(curl -s -o /dev/null -w '%{http_code}' "http://$LISTEN/api/v1/stats")
		[ "$_code" = 401 ] && ok "request without token gets 401" || bad "request without token gets [$_code]"
	else
		echo "   пропуск: curl не установлен"
	fi
	check "client with token works" sh -c "'$SNIQ' --listen '$LISTEN' --token '$TOKEN' stats | grep -q version"
}

test_live() {
	say "живой HTTPS с этой машины"
	command -v curl >/dev/null 2>&1 || { echo "   пропуск: curl не установлен"; return; }
	if curl -s --max-time 10 -o /dev/null https://www.example.com; then
		if wait_name www.example.com; then ok "SNI of the curl request is in the table"; else bad "www.example.com not seen"; fi
	else
		echo "   пропуск: нет доступа к сети"
	fi
}

[ "$(id -u)" = 0 ] || { echo "e2e: нужен root"; exit 2; }
[ -x "$SNIQ" ] || { echo "e2e: нет $SNIQ, соберите make"; exit 2; }
[ -x "$PKTGEN" ] || { echo "e2e: нет $PKTGEN, соберите make tools"; exit 2; }
command -v ip >/dev/null 2>&1 || { echo "e2e: нет ip"; exit 2; }

write_conf "443"
if [ "$MODE" = loopback ]; then
	any() { own --dst "$ANY_IP" "$@"; }
	ANY_IP=127.0.0.1
	DAEMON_ARGS="-i none"
	start_daemon
else
	any() { lan --dst "$ANY_IP" "$@"; }
	ANY_IP=$API_IP
	setup_net
	start_daemon
	check "autodetect found $BR and own" has_word "$(sources)" "$BR"
	check "own traffic capture is on" has_word "$(sources)" "own"
fi

test_own
test_events
test_reload
if [ "$MODE" != loopback ]; then
	test_lan
	test_transit
fi
test_api
test_snapshot
test_token
test_live
stop_daemon

if [ "$FAILED" = 0 ]; then
	echo "e2e: $OK проверок пройдено"
	exit 0
fi
echo "e2e: $FAILED проверок провалено из $((OK + FAILED))"
echo "--- журнал демона"
cat "$WORK/daemon.log"
exit 1
