#!/usr/bin/env bash
#
# W12 P2P acceptance: two independent network namespaces join one InviteOnly
# network through the production invitation flow, then exchange direct UDP P2P
# traffic and virtual IPv6 ICMP without an Exit Node.
#
# The Coordinator and both peers each run in their own netns with a dedicated
# routed veth underlay. No Exit Node, remote HK egress, router OpenClash policy,
# host default route or firewall rule is used by this test. The only host
# networking changes are three private network namespaces and two 10.78.x/24
# veth pairs; all TUN, route and policy changes stay inside those namespaces.
#
# Run as root:
#   scripts/test-w12-p2p-invite-netns.sh
# Set W7_VERIFY_TUN_REBUILD=1 to also check the owner operation on a live TUN.
# FIP6_BENCH_RUNS=3 runs a direct-path A/B diagnostic instead of the echo tests.
# FIP6_BENCH_BIN can select a release binary built from a different revision.
# FIP6_BENCH_IMPL=wireguard-go runs the same workloads on a WireGuard tunnel.
# Set WG_GO_BIN to a pinned wireguard-go executable.
# Set FIP6_BENCH_METRICS=1 with a binary supporting the dataplane_metrics IPC request.
# FIP6_BENCH_CASES selects a space-separated subset, including tcp2 and tcp4.
# FIP6_BENCH_CRYPTO_WORKERS sets p2p.crypto_workers before invitation startup.
# FIP6_BENCH_INBOUND_QUEUE_CAPACITY sets the packet queue before invitation startup.
# FIP6_BENCH_PERF_EVENTS overrides the perf stat event list.
# FIP6_BENCH_UDP_GSRO=1 enables iperf3's application-side UDP offload for comparison.
# FIP6_BENCH_UDP_WINDOW sets the iperf3 socket buffer size for UDP comparisons.
# FIP6_BENCH_UDP_SEQUENCE=1 uses a sequenced UDP sender and draining receiver
# for unlimited UDP cases. It records exact unique counts, including tail loss.
# FIP6_BENCH_WARMUP_ATTEMPTS overrides direct-path warmup probes (default 10).
# FIP6_BENCH_TUN_FQ_CODEL_TARGET optionally tunes both TUN qdiscs (e.g. 10ms).
# FIP6_BENCH_REQUIRE_ZERO_LOSS=1 requires zero ICMP/UDP loss, TCP retransmits,
# kernel UDP receive-buffer errors, dataplane queue drops, and qdisc drops.
# FIP6_VERIFY_UDP_SEGMENT=1 adds a Linux UDP_SEGMENT echo check.
# Benchmark CPU placement separates tunnel nodes from the iperf endpoints:
# sender/probe 0-1, node1 2-3, receiver 4-5, node2 6-7, Coordinator 8.

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${FIP6_BENCH_BIN:-$ROOT/target/release/fuckipv6}"
BENCH_IMPL="${FIP6_BENCH_IMPL:-fuckipv6}"
WG_GO_BIN="${WG_GO_BIN:-$(command -v wireguard-go || true)}"
BENCH_SENDER_CPUS="0-1"
BENCH_NODE1_CPUS="2-3"
BENCH_RECEIVER_CPUS="4-5"
BENCH_NODE2_CPUS="6-7"
BENCH_PROBE_CPUS="0-1"
BENCH_COORDINATOR_CPU="8"
BENCH_PERF_CPUS="0-8"
NETWORK="w12-p2p-invite"
NSH="w12pinvh"
NS1="w12pinv1"
NS2="w12pinv2"
VH1="w12pi1h"
VN1="w12pi1n"
VH2="w12pi2h"
VN2="w12pi2n"
HOST_PORT=19666
RELAY_PORT=19667
WEBUI_HOST=18980
WEBUI1=18981
WEBUI2=18982
TCP_ECHO_PORT=19091
UDP_ECHO_PORT=19092
WORK="/tmp/w12-p2p-invite.$(date -u +%Y%m%dT%H%M%SZ).$$"

HPID=""
N1PID=""
N2PID=""
TCPDUMP1_PID=""
TCPDUMP2_PID=""
TCPDUMP_TUN1_PID=""
TCPDUMP_TUN2_PID=""
TCP_ECHO1_PID=""
TCP_ECHO2_PID=""
UDP_ECHO1_PID=""
UDP_ECHO2_PID=""
UDP_SEQUENCE_PID=""
ECHO_V4_PIDS=()

info() { printf '[INFO] %s\n' "$*"; }
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }

require_tools() {
    local tool
    local -a tools=(git ip jq mount perl ping python3 ss unshare)
    if [ -n "${FIP6_BENCH_RUNS:-}" ]; then
        tools+=(iperf3 perf taskset tc)
        if [ "${FIP6_BENCH_UDP_SEQUENCE:-0}" = 1 ]; then
            tools+=(cc)
        fi
        if [ "$BENCH_IMPL" = wireguard-go ]; then
            tools+=(wg)
        fi
    else
        tools+=(tcpdump)
    fi
    for tool in "${tools[@]}"; do
        command -v "$tool" >/dev/null 2>&1 || fail "missing required tool: $tool"
    done
}

kill_pid_checked() {
    local pid=$1 sig=$2
    [ -n "$pid" ] || return 0
    case "$pid" in
        *[!0-9]*) return 0 ;;
    esac
    kill -"$sig" "$pid" 2>/dev/null || true
}

kill_runtime_locks() {
    local dir=$1 lock pid
    for lock in "$dir/control.lock" "$dir/node.lock"; do
        [ -f "$lock" ] || continue
        pid=$(tr -dc '0-9' <"$lock" 2>/dev/null || true)
        [ -n "$pid" ] || continue
        kill_pid_checked "$pid" TERM
    done
}

cleanup() {
    set +e
    info "cleanup: stopping only PIDs created by this run"
    kill_pid_checked "$TCPDUMP1_PID" TERM
    kill_pid_checked "$TCPDUMP2_PID" TERM
    kill_pid_checked "$TCPDUMP_TUN1_PID" TERM
    kill_pid_checked "$TCPDUMP_TUN2_PID" TERM
    kill_pid_checked "$TCP_ECHO1_PID" TERM
    kill_pid_checked "$TCP_ECHO2_PID" TERM
    kill_pid_checked "$UDP_ECHO1_PID" TERM
    kill_pid_checked "$UDP_ECHO2_PID" TERM
    kill_pid_checked "$UDP_SEQUENCE_PID" TERM
    local pid
    for pid in "${ECHO_V4_PIDS[@]}"; do kill_pid_checked "$pid" TERM; done
    kill_pid_checked "$N1PID" TERM
    kill_pid_checked "$N2PID" TERM
    kill_pid_checked "$HPID" TERM
    for dir in "$WORK/host" "$WORK/node1" "$WORK/node2" "$WORK/rejected"; do
        kill_runtime_locks "$dir/run"
    done
    sleep 2
    kill_pid_checked "$TCPDUMP1_PID" KILL
    kill_pid_checked "$TCPDUMP2_PID" KILL
    kill_pid_checked "$TCPDUMP_TUN1_PID" KILL
    kill_pid_checked "$TCPDUMP_TUN2_PID" KILL
    kill_pid_checked "$TCP_ECHO1_PID" KILL
    kill_pid_checked "$TCP_ECHO2_PID" KILL
    kill_pid_checked "$UDP_ECHO1_PID" KILL
    kill_pid_checked "$UDP_ECHO2_PID" KILL
    kill_pid_checked "$UDP_SEQUENCE_PID" KILL
    for pid in "${ECHO_V4_PIDS[@]}"; do kill_pid_checked "$pid" KILL; done
    kill_pid_checked "$N1PID" KILL
    kill_pid_checked "$N2PID" KILL
    kill_pid_checked "$HPID" KILL
    for dir in "$WORK/host" "$WORK/node1" "$WORK/node2" "$WORK/rejected"; do
        kill_runtime_locks "$dir/run"
    done
    ip netns delete "$NS1" >/dev/null 2>&1 || true
    ip netns delete "$NS2" >/dev/null 2>&1 || true
    ip netns delete "$NSH" >/dev/null 2>&1 || true
    info "evidence retained at $WORK"
}

# The node rejects local IPC peers from a different network namespace, so every
# CLI-side probe has to run inside the namespace that owns the socket.
declare -A SOCKET_NS=()

socket_namespace() {
    printf '%s' "${SOCKET_NS[$1]:-}"
}

ipc_command() {
    local socket_path=$1 command_json=$2 mode=${3:-execute} ns
    ns=$(socket_namespace "$socket_path")
    if [ -n "$ns" ]; then
        ip netns exec "$ns" python3 "$WORK/ipc_client.py" "$socket_path" "$command_json" "$mode"
    else
        python3 "$WORK/ipc_client.py" "$socket_path" "$command_json" "$mode"
    fi
}

write_ipc_client() {
    cat >"$WORK/ipc_client.py" <<'PYCLIENT'
import json
import socket
import struct
import sys

socket_path, command_json, mode = sys.argv[1:4]
command = json.loads(command_json)
request_id = 1
# Kept in sync with crates/client/src/local_ipc.rs PROTOCOL_VERSION.
PROTOCOL_VERSION = 6
FRAME_HEADER = struct.Struct(">4sHBBI")


def recv_exact(stream, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = stream.recv(remaining)
        if not chunk:
            raise RuntimeError("local IPC closed before a complete frame arrived")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(stream, kind, value):
    payload = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    stream.sendall(FRAME_HEADER.pack(b"FKIP", PROTOCOL_VERSION, kind, 0, len(payload)))
    stream.sendall(payload)


def recv_frame(stream):
    magic, version, kind, reserved, length = FRAME_HEADER.unpack(recv_exact(stream, 12))
    if magic != b"FKIP" or version != PROTOCOL_VERSION or reserved != 0:
        raise RuntimeError("invalid local IPC frame header")
    if length > 1024 * 1024:
        raise RuntimeError("oversized local IPC frame")
    return kind, json.loads(recv_exact(stream, length))


with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
    stream.settimeout(30)
    stream.connect(socket_path)
    send_frame(stream, 1, {"protocol_version": PROTOCOL_VERSION, "role": "cli"})
    kind, hello = recv_frame(stream)
    if kind != 2 or hello.get("protocol_version") != PROTOCOL_VERSION:
        raise RuntimeError(f"local IPC handshake failed: {hello}")
    if mode == "execute":
        command = {"type": "execute", "data": {"request_id": request_id, "command": command}}
    elif mode != "raw":
        raise ValueError(f"unexpected IPC request mode: {mode}")
    send_frame(stream, 3, {"request_id": request_id, "command": command})
    while True:
        kind, value = recv_frame(stream)
        if kind == 5:
            continue
        if kind == 6:
            raise RuntimeError(f"local IPC error: {value}")
        if kind != 4:
            raise RuntimeError(f"unexpected local IPC frame kind: {kind}")
        break

if mode == "raw":
    print(json.dumps(value, indent=2, ensure_ascii=False))
    raise SystemExit(0)

if value.get("type") != "node_command":
    raise RuntimeError(f"unexpected local IPC response: {value}")
result = value.get("data")
if not isinstance(result, dict):
    raise RuntimeError(f"unexpected local IPC response: {value}")
if result.get("request_id") != request_id:
    raise RuntimeError(f"local IPC request id mismatch: {result}")
outcome = result.get("outcome", {})
if outcome.get("status") == "rejected":
    print(json.dumps(outcome, indent=2, ensure_ascii=False))
    raise SystemExit(3)
print(json.dumps(outcome, indent=2, ensure_ascii=False))
PYCLIENT
}

snapshot_to() {
    local socket_path=$1 output=$2
    ipc_command "$socket_path" '{"command":"get_snapshot"}' >"$output"
}

configure_benchmark_dataplane() {
    local side=$1 socket_path=$2 workers=$3 capacity=$4 coordinator_url join_command config_command
    local revision networks
    coordinator_url="ws://10.78.1.1:$HOST_PORT"

    join_command=$(jq -cn --arg target "$coordinator_url" --arg name "$NETWORK" \
        '{command:"join_network",payload:{target:$target,network_name:$name,start:false}}')
    ipc_command "$socket_path" "$join_command" >"$WORK/node$side-bench-config-join.json"
    jq -e '.status == "completed" and (.data.message | contains("已保存"))' \
        "$WORK/node$side-bench-config-join.json" >/dev/null \
        || fail "node$side failed to create the offline benchmark config"

    ipc_command "$socket_path" '{"command":"get_configuration"}' \
        >"$WORK/node$side-bench-config-before.json"
    revision=$(jq -er '.data.revision' "$WORK/node$side-bench-config-before.json")
    networks=$(jq -cer --arg name "$NETWORK" --arg workers "$workers" --arg capacity "$capacity" '
        .data.networks
        | if has($name) then
            .[$name].p2p |= (
                if $workers != "" then .crypto_workers = ($workers | tonumber) else . end
                | if $capacity != "" then .inbound_queue_capacity = ($capacity | tonumber) else . end
            )
          else error("benchmark network config is missing") end
    ' "$WORK/node$side-bench-config-before.json")
    config_command=$(jq -cn --argjson revision "$revision" --argjson networks "$networks" \
        '{command:"apply_configuration",payload:{expected_revision:$revision,networks:$networks}}')
    ipc_command "$socket_path" "$config_command" >"$WORK/node$side-bench-config-applied.json"
    jq -e --arg name "$NETWORK" --arg workers "$workers" --arg capacity "$capacity" '
        .status == "configuration_applied"
        and ($workers == "" or .data.document.networks[$name].p2p.crypto_workers == ($workers | tonumber))
        and ($capacity == "" or .data.document.networks[$name].p2p.inbound_queue_capacity == ($capacity | tonumber))
    ' "$WORK/node$side-bench-config-applied.json" >/dev/null \
        || fail "node$side did not apply the requested dataplane settings"
    info "node$side benchmark config: crypto_workers=${workers:-auto} inbound_queue_capacity=${capacity:-default} (revision $revision)"
}

verify_tun_rebuild() {
    local socket_path=$1 ns=$2 tun=$3 peer_v4=$4 peer_v6=$5
    local before after submit lookup operation_id audit_id resolver_path binlog phase family address i
    resolver_path="$WORK/w7-resolv-before.txt"
    binlog="$WORK/w7-rebuild-operation.json"
    info "W7: rebuilding a live Linux TUN through the owner operation service"

    ip netns exec "$ns" cat /etc/resolv.conf >"$resolver_path"
    before=$(ip -n "$ns" -j link show dev "$tun" | jq -er '.[0].ifindex')
    snapshot_to "$socket_path" "$WORK/w7-before.json"
    jq -e '
        .data.tun_capabilities | .platform == "linux" and .supported and .can_rebuild
    ' "$WORK/w7-before.json" >/dev/null || fail "Linux TUN rebuild is not available"

    submit=$(jq -cn --arg network "$NETWORK" --arg key "$(python3 -c '
import secrets
print("idem_" + secrets.token_urlsafe(32))')" '
        {type:"submit_operation",data:{request:{request_id:1,command:{command:"rebuild_tun",
          payload:{network_name:$network}}},idempotency_key:$key,source:"w7-linux-netns"}}')
    ipc_command "$socket_path" "$submit" raw >"$binlog"
    operation_id=$(jq -er '.data.operation_id' "$binlog")
    lookup=$(jq -cn --arg id "$operation_id" '{type:"lookup_operation",data:{operation_id:$id}}')
    phase=""
    for ((i = 0; i < 90; i++)); do
        phase=$(jq -er '.data.state' "$binlog")
        case "$phase" in
            succeeded|failed|cancelled|timed_out) break ;;
        esac
        sleep 1
        ipc_command "$socket_path" "$lookup" raw >"$binlog"
    done
    jq -e --arg network "$NETWORK" '
        .type == "operation" and (.data | .state == "succeeded" and .kind == "tun_rebuild"
          and .target.kind == "network" and .target.id == $network
          and .result.outcome.status == "completed")
    ' "$binlog" >/dev/null || { jq -c '.data | {kind,target,state,error}' "$binlog" >&2; fail "TUN rebuild operation did not succeed"; }

    wait_for_peer "$socket_path" "$WORK/w7-after.json" "$peer_v6" 90 || fail "peer did not recover after TUN rebuild"
    after=$(ip -n "$ns" -j link show dev "$tun" | jq -er '.[0].ifindex')
    [ "$after" != "$before" ] || fail "TUN interface was not replaced"
    jq -e --arg tun "$tun" --argjson index "$after" '
        any(.data.interfaces[]?; .name == $tun and .index == $index and .kind == "tun"
          and .ownership == "product" and .mtu == 1280 and .status == "up"
          and any(.addresses[]; .address | contains(":"))
          and any(.addresses[]; .address | contains(".")))
    ' "$WORK/w7-after.json" >/dev/null || fail "authoritative interface snapshot does not match the rebuilt TUN"
    audit_id=$(jq -er --arg op "$operation_id" '
        first(.data.recent_activity[]? | select(.operation_id == $op and .action == "node.tun.rebuild"
          and .outcome == "succeeded")) | .audit_id
    ' "$WORK/w7-after.json")
    find "$WORK/node1" -name 'owner-security-audit.*.jsonl' -exec jq -c --arg id "$audit_id" --arg op "$operation_id" '
        .entry | select(.audit_id == $id and .operation_id == $op and .outcome == "succeeded")
        | {action,outcome}
    ' {} + >"$WORK/w7-rebuild-audit.json"
    [ -s "$WORK/w7-rebuild-audit.json" ] || fail "TUN rebuild activity has no matching durable audit"

    for family in 4 6; do
        address=$peer_v4
        [ "$family" = 4 ] || address=$peer_v6
        ip -n "$ns" -j "-$family" route get "$address" | jq -e --arg tun "$tun" '.[0].dev == $tun' >/dev/null \
            || fail "IPv$family peer route was not restored"
        ip netns exec "$ns" ping "-$family" -c 3 -W 2 "$address" >"$WORK/w7-ping-ipv$family.log" \
            || fail "IPv$family traffic did not recover after TUN rebuild"
    done

    ipc_command "$socket_path" "$(jq -cn --arg network "$NETWORK" '
        {command:"stop_networks",payload:{networks:[$network],all:false}}')" >"$WORK/w7-stop.json"
    if ip -n "$ns" link show dev "$tun" >/dev/null 2>&1; then
        fail "rebuilt TUN survived stop_networks"
    fi
    for family in 4 6; do
        # MeshOnly must not leave an owned policy rule or a virtual route behind.
        ip -n "$ns" "-$family" rule show >"$WORK/w7-ipv$family-rules-after.txt"
        if grep -Eq '(proto|protocol) (openr|99)([[:space:]]|$)' "$WORK/w7-ipv$family-rules-after.txt"; then
            fail "IPv$family product policy rule survived stop_networks"
        fi
        ip -n "$ns" "-$family" route show table all >"$WORK/w7-ipv$family-routes-after.txt"
        if grep -Eq "dev $tun([[:space:]]|$)" "$WORK/w7-ipv$family-routes-after.txt"; then
            fail "IPv$family TUN route survived stop_networks"
        fi
    done
    ip netns exec "$ns" cat /etc/resolv.conf | cmp -s "$resolver_path" - || fail "MeshOnly changed resolver configuration"
    info "PASS W7: Linux TUN replaced (ifindex $before -> $after), IPv4/IPv6 restored, audit recorded, TUN/routes removed on stop"
}

wait_for_file() {
    local path=$1 attempts=${2:-60}
    local i
    for ((i = 0; i < attempts; i++)); do
        [ -s "$path" ] && return 0
        sleep 1
    done
    return 1
}

wait_for_socket() {
    local path=$1 attempts=${2:-60}
    local i
    for ((i = 0; i < attempts; i++)); do
        [ -S "$path" ] && return 0
        sleep 1
    done
    return 1
}

wait_for_network_online() {
    local socket_path=$1 output=$2 attempts=${3:-90}
    local i status ip
    for ((i = 0; i < attempts; i++)); do
        if snapshot_to "$socket_path" "$output"; then
            status=$(jq -r --arg n "$NETWORK" '.data.networks[]? | select(.name==$n) | .status' "$output" 2>/dev/null | head -1)
            ip=$(jq -r --arg n "$NETWORK" '.data.networks[]? | select(.name==$n) | .assigned_ipv6 // empty' "$output" 2>/dev/null | head -1)
            if [ "$status" = online ] && [ -n "$ip" ]; then
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

wait_for_peer() {
    local socket_path=$1 output=$2 peer_ip=$3 attempts=${4:-60}
    local i active healthy online
    for ((i = 0; i < attempts; i++)); do
        if snapshot_to "$socket_path" "$output"; then
            readarray -t peer_state < <(jq -r --arg ip "$peer_ip" \
                '.data.peers[]? | select(.virtual_ipv6==$ip) | [.online,.p2p_active,.p2p_healthy] | @tsv' \
                "$output" 2>/dev/null | head -1 | tr '\t' '\n')
            online=${peer_state[0]:-false}
            active=${peer_state[1]:-false}
            healthy=${peer_state[2]:-false}
            if [ "$online" = true ] && [ "$active" = true ] && [ "$healthy" = true ]; then
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

assert_target_peer() {
    local snapshot=$1 peer_ip=$2 expected_endpoint_prefix=$3 label=$4
    jq -e --arg ip "$peer_ip" --arg prefix "$expected_endpoint_prefix" '
        [.data.peers[]? | select(.virtual_ipv6==$ip)
          | select(.online==true and .p2p_active==true and .p2p_healthy==true)
          | select(any(.endpoints[]?; startswith($prefix)))] | length == 1
    ' "$snapshot" >/dev/null || fail "$label does not show a healthy direct P2P peer at $expected_endpoint_prefix"
}

assert_peer_traffic() {
    local snapshot=$1 peer_ip=$2 label=$3
    jq -e --arg ip "$peer_ip" '
        [.data.peers[]? | select(.virtual_ipv6==$ip)
          | select(.traffic.p2p_rx_packets > 0 and .traffic.p2p_tx_packets > 0)] | length == 1
    ' "$snapshot" >/dev/null || fail "$label does not show bidirectional P2P packet traffic"
}

run_tcp_echo_test() {
    local ns=$1 peer_ip=$2 label=$3 payload_bytes=${4:-262144}
    timeout 30s ip netns exec "$ns" python3 "$WORK/tcp_echo_client.py" "$peer_ip" "$TCP_ECHO_PORT" "$payload_bytes" \
        >"$WORK/$label-tcp.json"
    jq -e '.ok == true' "$WORK/$label-tcp.json" >/dev/null || fail "$label TCP echo verification failed"
}

run_udp_echo_test() {
    local ns=$1 peer_ip=$2 label=$3 datagrams=${4:-64}
    timeout 30s ip netns exec "$ns" python3 "$WORK/udp_echo_client.py" "$peer_ip" "$UDP_ECHO_PORT" "$datagrams" \
        >"$WORK/$label-udp.json"
    jq -e '.ok == true' "$WORK/$label-udp.json" >/dev/null || fail "$label UDP echo verification failed"
}

verify_udp_segmentation() {
    local ns=$1 peer_ip=$2 label=$3
    timeout 30s ip netns exec "$ns" python3 - "$peer_ip" "$UDP_ECHO_PORT" >"$WORK/$label-udp-segment.json" <<'PYUDP'
import json
import socket
import struct
import sys

address, port = sys.argv[1], int(sys.argv[2])
family = socket.AF_INET6 if ":" in address else socket.AF_INET
segment_size = 257
segments = [bytes([index]) * segment_size for index in range(16)] + [b"short tail"]
with socket.socket(family, socket.SOCK_DGRAM) as stream:
    stream.settimeout(3)
    stream.connect((address, port))
    # UDP_SEGMENT uses a native-endian uint16 ancillary value on Linux.
    stream.sendmsg(segments, [(socket.IPPROTO_UDP, 103, struct.pack("=H", segment_size))])
    received = [stream.recv(65536) for _ in segments]
if received != segments:
    raise RuntimeError("segmented UDP echo did not preserve datagram contents and order")
print(json.dumps({"datagrams": len(received), "short_tail_bytes": len(received[-1])}))
PYUDP
}

wait_for_echo_port() {
    local ns=$1 address=$2 port=$3 label=$4 attempts=${5:-30}
    local i
    for ((i = 0; i < attempts; i++)); do
        if ip netns exec "$ns" python3 - "$address" "$port" <<'PY' >/dev/null 2>&1
import socket
import sys

address, port = sys.argv[1], int(sys.argv[2])
with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM) as stream:
    stream.settimeout(1)
    stream.connect((address, port))
PY
        then
            return 0
        fi
        sleep 1
    done
    fail "$label echo service did not start on $address:$port"
}

# The first candidate configuration is the credential-free bootstrap write the
# Coordinator accepts before any term exists. Publishing the owner declaration
# then makes that candidate healthy, which is the Coordinator's own gate for
# membership governance. Without this step a brand-new network stays frozen.
bootstrap_coordinator_governance() {
    local socket_path=$1 network=$2 owner_node=$3
    local ENDPOINT="10.78.1.1:$HOST_PORT"
    local now_ms expires_ms command
    now_ms=$(date +%s%3N)
    expires_ms=$((now_ms + 3600000))
    command=$(jq -cn --arg n "$network" --arg id "$owner_node" --argjson exp "$expires_ms" \
        '{command:"update_coordinator_candidates",payload:{network_name:$n,expected_revision:0,candidates:[{node_id:$id,priority:10}],expires_at_unix_ms:$exp}}')
    if ! ipc_command "$socket_path" "$command" >"$WORK/bootstrap-candidates.json" 2>"$WORK/bootstrap-candidates.err"; then
        sed -e 's/\x1b\[[0-9;]*m//g' "$WORK/bootstrap-candidates.err" >&2 || true
        fail "bootstrap candidate configuration was rejected"
    fi
    # The declaration must claim a public path, otherwise the candidate is
    # projected as degraded ("coordinator.candidate.no_public_path") and the
    # Coordinator keeps governance frozen.
    command=$(jq -cn --arg n "$network" --arg endpoint "$ENDPOINT" \
        '{command:"publish_coordinator_candidate_declaration",payload:{network_name:$n,willingness:"willing",public_reachability:{public_endpoint:$endpoint,reachable_via_relay:true},resources:{cpu_cores:1,memory_bytes:268435456,max_connections:64},validity_ms:600000}}')
    if ! ipc_command "$socket_path" "$command" >"$WORK/bootstrap-declaration.json" 2>"$WORK/bootstrap-declaration.err"; then
        sed -e 's/\x1b\[[0-9;]*m//g' "$WORK/bootstrap-declaration.err" >&2 || true
        fail "bootstrap candidate declaration was rejected"
    fi
    info "bootstrap governance: candidate revision 1 and owner declaration published"
}

start_wireguard_go_diagnostic() {
    IP1=fd00::1003
    IP2=fd00::1004
    TUN1="w12wg1$$"
    TUN2="w12wg2$$"
    local ns interface local_ip local_port peer_ip peer_port peer_addr local_key peer_key
    (umask 077; wg genkey >"$WORK/wg1.key"; wg genkey >"$WORK/wg2.key")
    ip netns exec "$NS1" taskset -c "$BENCH_NODE1_CPUS" "$WG_GO_BIN" -f "$TUN1" >"$WORK/wg1.log" 2>&1 &
    N1PID=$!
    ip netns exec "$NS2" taskset -c "$BENCH_NODE2_CPUS" "$WG_GO_BIN" -f "$TUN2" >"$WORK/wg2.log" 2>&1 &
    N2PID=$!
    local side attempt
    for side in 1 2; do
        if [ "$side" -eq 1 ]; then
            ns=$NS1 interface=$TUN1 local_ip=$IP1 local_port=19668 peer_ip=$IP2 peer_port=19669 peer_addr=10.78.2.2
            local_key=$WORK/wg1.key peer_key=$WORK/wg2.key
        else
            ns=$NS2 interface=$TUN2 local_ip=$IP2 local_port=19669 peer_ip=$IP1 peer_port=19668 peer_addr=10.78.1.2
            local_key=$WORK/wg2.key peer_key=$WORK/wg1.key
        fi
        for attempt in $(seq 1 50); do
            if ip netns exec "$ns" wg show "$interface" >/dev/null 2>&1; then
                break
            fi
            sleep 0.1
        done
        ip netns exec "$ns" wg set "$interface" private-key "$local_key" listen-port "$local_port" \
            peer "$(wg pubkey <"$peer_key")" endpoint "$peer_addr:$peer_port" allowed-ips "$peer_ip/128"
        ip -n "$ns" link set dev "$interface" mtu 1280 up
        ip -n "$ns" -6 addr add "$local_ip/64" dev "$interface" nodad
    done
    rm -- "$WORK/wg1.key" "$WORK/wg2.key"
}

snapshot_dataplane_diagnostic() {
    local raw=$1
    if [ "$BENCH_IMPL" = wireguard-go ]; then
        ip netns exec "$NS1" wg show "$TUN1" transfer >"${raw}1.transfer"
        ip netns exec "$NS2" wg show "$TUN2" transfer >"${raw}2.transfer"
    else
        snapshot_to "$NODE1_SOCK" "${raw}1.json"
        snapshot_to "$NODE2_SOCK" "${raw}2.json"
        if [ "${FIP6_BENCH_METRICS:-0}" = 1 ]; then
            ipc_command "$NODE1_SOCK" '{"type":"dataplane_metrics"}' raw >"${raw}1.metrics.json"
            ipc_command "$NODE2_SOCK" '{"type":"dataplane_metrics"}' raw >"${raw}2.metrics.json"
        fi
    fi
}

snapshot_dataplane_counters() {
    local raw=$1 side ns tun underlay
    for side in 1 2; do
        if [ "$side" -eq 1 ]; then
            ns=$NS1 tun=$TUN1 underlay=$VN1
        else
            ns=$NS2 tun=$TUN2 underlay=$VN2
        fi
        ip netns exec "$ns" cat /proc/net/snmp /proc/net/snmp6 >"$raw$side.snmp"
        # Capture the live P2P UDP socket's effective receive-buffer limit and
        # queued memory alongside kernel drop counters for each sample.
        ip netns exec "$ns" ss -u -a -n -m -p >"$raw$side.udp-sockets"
        # Per-CPU backlog drops identify ingress loss after a successful TUN
        # write but before IPv6/UDP socket delivery. softnet_stat columns are
        # hexadecimal: processed, dropped, time_squeeze, cpu_collision,
        # received_rps, and flow_limit_count.
        ip netns exec "$ns" cat /proc/net/softnet_stat >"$raw$side.softnet_stat"
        ip -n "$ns" -s -j link show >"$raw$side.links.json"
        ip netns exec "$ns" tc -s -j qdisc show dev "$tun" >"$raw$side.tun-qdisc.json"
        ip netns exec "$ns" tc -s -j qdisc show dev "$underlay" >"$raw$side.underlay-qdisc.json"
    done
    ip -n "$NSH" -s -j link show >"$raw.router.links.json"
}

warm_dataplane_diagnostic() {
    local attempt attempts="${FIP6_BENCH_WARMUP_ATTEMPTS:-10}" probe1 probe2
    [[ "$attempts" =~ ^[1-9][0-9]*$ ]] || fail "invalid direct-path warmup attempt count"
    for attempt in $(seq 1 "$attempts"); do
        if [ "$BENCH_IMPL" = fuckipv6 ]; then
            # Exercise the peer's built-in endpoint probe before relying on
            # best-effort ICMP traffic to discover a healthy UDP path.
            probe1=$(ipc_command "$NODE1_SOCK" "{\"command\":\"probe_peer\",\"payload\":{\"network_name\":\"$NETWORK\",\"target\":\"$IP2\",\"timeout_ms\":1000}}" 2>/dev/null || true)
            probe2=$(ipc_command "$NODE2_SOCK" "{\"command\":\"probe_peer\",\"payload\":{\"network_name\":\"$NETWORK\",\"target\":\"$IP1\",\"timeout_ms\":1000}}" 2>/dev/null || true)
            printf '%s\n' "$probe1" >"$WORK/warmup-probe1.json"
            printf '%s\n' "$probe2" >"$WORK/warmup-probe2.json"
            if ! jq -e '.status == "probe" and .data.p2p_active and (.data.timed_out | not)' <<<"$probe1" >/dev/null ||
                ! jq -e '.status == "probe" and .data.p2p_active and (.data.timed_out | not)' <<<"$probe2" >/dev/null; then
                sleep 1
                continue
            fi
        fi
        if ip netns exec "$NS1" ping -6 -n -c 4 -i 0.2 -W 1 "$IP2" >>"$WORK/warmup.ping"; then
            if [ "$BENCH_IMPL" = wireguard-go ]; then
                return 0
            fi
            snapshot_to "$NODE1_SOCK" "$WORK/warmup1.json"
            snapshot_to "$NODE2_SOCK" "$WORK/warmup2.json"
            if jq -e --arg peer "$IP2" 'any(.data.peers[];
                    .virtual_ipv6 == $peer and .p2p_active and .last_tx_path == "direct")' \
                    "$WORK/warmup1.json" >/dev/null &&
                jq -e --arg peer "$IP1" 'any(.data.peers[];
                    .virtual_ipv6 == $peer and .p2p_active and .last_tx_path == "direct")' \
                    "$WORK/warmup2.json" >/dev/null; then
                return 0
            fi
        fi
        sleep 1
    done
    fail "diagnostic warmup failed to establish a bidirectional direct path"
}

run_sequence_udp() {
    local raw=$1 payload=$2 attempt
    ip netns exec "$NS2" taskset -c "$BENCH_RECEIVER_CPUS" "$WORK/udp-sequence" \
        recv "$IP2" "$UDP_ECHO_PORT" "$payload" "${FIP6_BENCH_DURATION:-10}" 2097152 >"$raw.sequence-recv" &
    UDP_SEQUENCE_PID=$!
    for attempt in $(seq 1 100); do
        if [ "$(head -n 1 "$raw.sequence-recv")" = ready ]; then break; fi
        kill -0 "$UDP_SEQUENCE_PID" 2>/dev/null || fail "sequence receiver exited before binding"
        sleep 0.05
    done
    [ "$(head -n 1 "$raw.sequence-recv")" = ready ] || fail "sequence receiver failed to bind"
    perf stat -a -C "$BENCH_PERF_CPUS" -x, -e "${FIP6_BENCH_PERF_EVENTS:-cycles,instructions,task-clock}" -o "$raw.perf" -- \
        ip netns exec "$NS1" taskset -c "$BENCH_SENDER_CPUS" "$WORK/udp-sequence" \
        send "$IP2" "$UDP_ECHO_PORT" "$payload" "${FIP6_BENCH_DURATION:-10}" 0 >"$raw.sequence-send" || return 1
    # The sender has finished. Keep consuming queued and in-flight datagrams
    # before interrupting the receiver, which drains until EAGAIN on shutdown.
    sleep 0.25
    kill_pid_checked "$UDP_SEQUENCE_PID" INT
    wait "$UDP_SEQUENCE_PID" || return 1
    UDP_SEQUENCE_PID=""
    jq -en --slurpfile sender "$raw.sequence-send" \
        --slurpfile receiver <(tail -n 1 "$raw.sequence-recv") --argjson payload "$payload" '
        $sender[0] as $s | $receiver[0] as $r |
        select($s.sent > 0 and $s.send_errors == 0 and $r.invalid == 0 and $r.duplicate == 0
            and $r.received <= $s.sent and $r.max_id < $s.sent) |
        {tool: "udp-sequence", sender: $s, receiver: $r, end: {
            sum_sent: {bytes: ($s.sent * $payload), packets: $s.sent, seconds: $s.seconds,
                bits_per_second: ($s.sent * $payload * 8 / $s.seconds)},
            sum_received: {bytes: ($r.received * $payload), packets: $r.received, seconds: $s.seconds,
                bits_per_second: ($r.received * $payload * 8 / $s.seconds),
                lost_packets: ($s.sent - $r.received),
                lost_percent: (100 * ($s.sent - $r.received) / $s.sent)}
        }}' >"$raw.json"
}

udp_rcvbuf_errors() {
    awk '
        $1 == "Udp:" && !header {
            for (i = 2; i <= NF; i++) if ($i == "RcvbufErrors") column = i
            header = 1
            next
        }
        $1 == "Udp:" && header { ipv4 = $(column); found4 = 1 }
        $1 == "Udp6RcvbufErrors" { ipv6 = $2; found6 = 1 }
        END {
            if (!found4 || !found6) exit 1
            print ipv4 + ipv6
        }
    ' "$1"
}

softnet_drops() {
    local processed dropped rest total=0
    while read -r processed dropped rest; do
        [[ "$dropped" =~ ^[[:xdigit:]]+$ ]] || return 1
        total=$((total + 16#$dropped))
    done <"$1"
    printf '%s\n' "$total"
}

capture_node_affinity() {
    local side pid
    for side in 1 2; do
        pid=$(sed -nE 's/.*\{"pid":([0-9]+),"role":"node","state":"ready"\}.*/\1/p' \
            "$WORK/node$side/node.log" | tail -1)
        [ -n "$pid" ] && [ -r "/proc/$pid/status" ] || return 1
        {
            printf 'pid=%s\n' "$pid"
            rg '^(Cpus_allowed_list|Mems_allowed_list):' "/proc/$pid/status"
            cat "/proc/$pid/cgroup"
        } >"$WORK/node$side.affinity"
    done
}

no_new_dataplane_drops() {
    local raw=$1 side before after qdisc
    for side in 1 2; do
        before=$(udp_rcvbuf_errors "$raw.before$side.snmp") || return 1
        after=$(udp_rcvbuf_errors "$raw.after$side.snmp") || return 1
        [ "$before" = "$after" ] || return 1

        before=$(softnet_drops "$raw.before$side.softnet_stat") || return 1
        after=$(softnet_drops "$raw.after$side.softnet_stat") || return 1
        [ "$before" = "$after" ] || return 1

        for qdisc in tun underlay; do
            jq -es '
                def drops: ([.[] | .drops // 0] | add // 0);
                (.[0] | drops) == (.[1] | drops)
            ' "$raw.before$side.$qdisc-qdisc.json" "$raw.after$side.$qdisc-qdisc.json" \
                >/dev/null || return 1
        done

        jq -es --arg network "$NETWORK" '
            def snapshot: .data[] | select(.network_name == $network);
            def dropped($m): [
                $m.global.tun_read_errors,
                $m.global.tun_write_errors,
                $m.global.tun_write_queue_drops,
                $m.global.p2p_send_errors,
                $m.global.p2p_recv_errors,
                $m.global.outbound_queue_full,
                $m.dataplane.udp.fallback_packets,
                $m.dataplane.inbound_queue.dropped_full,
                $m.dataplane.inbound_queue.dropped_byte_full,
                $m.dataplane.inbound_queue.rejected_closed
            ];
            (.[0] | snapshot) as $before | (.[1] | snapshot) as $after |
            dropped($before) == dropped($after)
        ' "$raw.before$side.metrics.json" "$raw.after$side.metrics.json" \
            >/dev/null || return 1
    done
}

record_dataplane_loss() {
    local raw=$1 payload=$2 sent received missing sequence_loss probe_sent probe_received
    local tcp_retransmits=0 udp_rcvbuf_delta=0 before after side
    read -r probe_sent probe_received < <(awk '/packets transmitted/ { print $1, $4 }' "$raw.ping")
    if [ "$payload" -gt 0 ]; then
        # UDP runs start at sequence zero with no omitted traffic. Byte totals
        # also expose missing tail packets beyond the last received sequence.
        read -r sent received sequence_loss < <(jq -er --argjson payload "$payload" '
            [.end.sum_sent.bytes / $payload, .end.sum_received.bytes / $payload,
             .end.sum_received.lost_packets]
            | select(all(.[]; type == "number" and . == floor and . >= 0)) | @tsv' "$raw.json")
        missing=$((sent - received))
    else
        sent=null received=null missing=null sequence_loss=null
    fi
    if [ "$payload" -eq 0 ]; then
        tcp_retransmits=$(jq -er '.end.sum_sent.retransmits // 0' "$raw.json") || \
            fail "iperf3 did not report TCP retransmissions for $raw"
    else
        tcp_retransmits=null
    fi
    for side in 1 2; do
        before=$(udp_rcvbuf_errors "$raw.before$side.snmp") || fail "cannot read IPv4/IPv6 UDP receive-buffer counters"
        after=$(udp_rcvbuf_errors "$raw.after$side.snmp") || fail "cannot read IPv4/IPv6 UDP receive-buffer counters"
        udp_rcvbuf_delta=$((udp_rcvbuf_delta + after - before))
    done
    jq -n --argjson sent "$sent" --argjson received "$received" --argjson missing "$missing" \
        --argjson sequence_loss "$sequence_loss" --argjson probe_sent "$probe_sent" \
        --argjson probe_received "$probe_received" --argjson tcp_retransmits "$tcp_retransmits" \
        --argjson udp_rcvbuf_delta "$udp_rcvbuf_delta" '
        {udp: {sent: $sent, received: $received, send_receive_gap: $missing, sequence_loss: $sequence_loss},
         tcp: {retransmits: $tcp_retransmits}, udp_rcvbuf_errors: $udp_rcvbuf_delta,
         icmp: {sent: $probe_sent, received: $probe_received, lost: ($probe_sent - $probe_received)}}' \
        >"$raw.loss.json"
}

run_dataplane_diagnostic() {
    local mtu repeat name large_payload acceptance_failed=0
    local strict_failed
    local -a cases
    read -ra cases <<<"${FIP6_BENCH_CASES:-tcp1 tcp8 udp_mtu udp64 udp_mtu_controlled udp64_controlled}"
    [ "${#cases[@]}" -gt 0 ] || fail "no benchmark cases selected"
    for name in "${cases[@]}"; do
        case "$name" in
            tcp1|tcp2|tcp4|tcp8|udp_mtu|udp64|udp_mtu_controlled|udp64_controlled) ;;
            *) fail "unknown benchmark case: $name" ;;
        esac
    done
    ip -n "$NS1" -d -j link show "$TUN1" >"$WORK/tun1.json"
    ip -n "$NS2" -d -j link show "$TUN2" >"$WORK/tun2.json"
    mtu=$(jq -er '.[0].mtu' "$WORK/tun1.json")
    [ "$mtu" = "$(jq -er '.[0].mtu' "$WORK/tun2.json")" ] || fail "peer MTUs differ"
    large_payload=$((mtu - 48))
    if [ "$BENCH_IMPL" = wireguard-go ]; then
        sha256sum "$WG_GO_BIN" >"$WORK/binary.sha256"
        "$WG_GO_BIN" --version >"$WORK/implementation.txt"
    else
        sha256sum "$BIN" >"$WORK/binary.sha256"
    fi
    sha256sum "${BASH_SOURCE[0]}" >"$WORK/runner.sha256"
    uname -r >"$WORK/kernel.txt"
    if [ "${FIP6_BENCH_UDP_SEQUENCE:-0}" = 1 ]; then
        cc -O2 -Wall -Wextra -Werror "$ROOT/scripts/w12-udp-sequence.c" -o "$WORK/udp-sequence"
        sha256sum "$ROOT/scripts/w12-udp-sequence.c" "$WORK/udp-sequence" >"$WORK/udp-sequence.sha256"
    fi
    iperf3 --version >"$WORK/iperf3-version.txt"
    perf --version >"$WORK/perf-version.txt"
    cat /proc/loadavg >"$WORK/load.before"
    for cpu in 0 1 2 3 4 5 6 7 8; do
        cat "/sys/devices/system/cpu/cpu${cpu}/cpufreq/scaling_governor" || true
    done >"$WORK/governors.txt"
    if [ -n "${FIP6_BENCH_TUN_FQ_CODEL_TARGET:-}" ]; then
        ip netns exec "$NS1" tc qdisc replace dev "$TUN1" root fq_codel target "$FIP6_BENCH_TUN_FQ_CODEL_TARGET"
        ip netns exec "$NS2" tc qdisc replace dev "$TUN2" root fq_codel target "$FIP6_BENCH_TUN_FQ_CODEL_TARGET"
    fi
    ip netns exec "$NS2" taskset -c "$BENCH_RECEIVER_CPUS" iperf3 -s -6 -B "$IP2" -p "$TCP_ECHO_PORT" \
        >"$WORK/iperf3-server.log" 2>&1 &
    TCP_ECHO2_PID=$!
    wait_for_echo_port "$NS2" "$IP2" "$TCP_ECHO_PORT" iperf3
    warm_dataplane_diagnostic

    for repeat in $(seq 1 "$FIP6_BENCH_RUNS"); do
        for name in "${cases[@]}"; do
            local -a flags=()
            local payload=0 omit=0 probe_count
            local raw="$WORK/$name-$repeat"
            case "$name" in
                tcp1|tcp2|tcp4|tcp8) omit=1; flags=(-P "${name#tcp}");;
                udp_mtu) payload=$large_payload; flags=(-u -l "$payload" -b 0);;
                udp64) payload=64; flags=(-u -l "$payload" -b 0);;
                udp_mtu_controlled) payload=$large_payload; flags=(-u -l "$payload" -b 50M);;
                udp64_controlled) payload=64; flags=(-u -l "$payload" -b 5M);;
            esac
            if [ "$payload" -gt 0 ] && [ "${FIP6_BENCH_UDP_GSRO:-0}" = 1 ]; then
                flags+=(--gsro)
            fi
            if [ "$payload" -gt 0 ] && [ -n "${FIP6_BENCH_UDP_WINDOW:-}" ]; then
                flags+=(-w "$FIP6_BENCH_UDP_WINDOW")
            fi
            probe_count=$((( ${FIP6_BENCH_DURATION:-10} + omit) * 100 + 50))
            cat /proc/loadavg >"$raw.load.before"
            snapshot_dataplane_diagnostic "$raw.before"
            snapshot_dataplane_counters "$raw.before"
            local ping_pid
            LC_ALL=C ip netns exec "$NS1" taskset -c "$BENCH_PROBE_CPUS" ping -6 -n -D -i 0.01 \
                -c "$probe_count" "$IP2" >"$raw.ping" 2>&1 &
            ping_pid=$!
            local test_ok=1
            if [ "${FIP6_BENCH_UDP_SEQUENCE:-0}" = 1 ] && [[ "$name" = udp64 || "$name" = udp_mtu ]]; then
                run_sequence_udp "$raw" "$payload"
            else
            perf stat -a -C "$BENCH_PERF_CPUS" -x, -e "${FIP6_BENCH_PERF_EVENTS:-cycles,instructions,task-clock}" -o "$raw.perf" -- \
                ip netns exec "$NS1" taskset -c "$BENCH_SENDER_CPUS" iperf3 -6 -c "$IP2" -p "$TCP_ECHO_PORT" \
                    -t "${FIP6_BENCH_DURATION:-10}" -O "$omit" -J "${flags[@]}" >"$raw.json" || test_ok=0
            fi
            wait "$ping_pid" || true
            [ "$test_ok" -eq 1 ] || fail "iperf3 failed on $name run $repeat"
            snapshot_dataplane_counters "$raw.after"
            snapshot_dataplane_diagnostic "$raw.after"
            record_dataplane_loss "$raw" "$payload"
            cat /proc/loadavg >"$raw.load.after"
            local side remote_ip remote_endpoint
            local direct=true no_relay=null
            for side in 1 2; do
                if [ "$BENCH_IMPL" = wireguard-go ]; then
                    awk 'NR == FNR { rx=$2; tx=$3; next } { ok = ($2 > rx && $3 > tx) }
                         END { exit !ok }' "$raw.before$side.transfer" "$raw.after$side.transfer" || direct=false
                    continue
                fi
                if [ "$side" -eq 1 ]; then
                    remote_ip=$IP2
                    remote_endpoint="10.78.2.2:"
                else
                    remote_ip=$IP1
                    remote_endpoint="10.78.1.2:"
                fi
                jq -es --arg peer "$remote_ip" --arg endpoint "$remote_endpoint" '
                    def target: .data.peers[] | select(.virtual_ipv6 == $peer);
                    (.[0] | target) as $before | (.[1] | target) as $after |
                    $after.p2p_active and $after.last_tx_path == "direct"
                    and any($after.endpoints[]; startswith($endpoint))
                    and $after.traffic.p2p_tx_packets > $before.traffic.p2p_tx_packets
                    and $after.traffic.p2p_rx_packets > $before.traffic.p2p_rx_packets' \
                    "$raw.before$side.json" "$raw.after$side.json" >/dev/null || direct=false
            done
            if [ "$BENCH_IMPL" = fuckipv6 ] && [ "${FIP6_BENCH_METRICS:-0}" = 1 ]; then
                no_relay=true
                for side in 1 2; do
                    jq -es --arg network "$NETWORK" '
                        def metrics: .data[] | select(.network_name == $network);
                        (.[0] | metrics) as $before | (.[1] | metrics) as $after |
                        $after.global.relay_attempts == $before.global.relay_attempts
                        and $after.dataplane.udp.fallback_packets == $before.dataplane.udp.fallback_packets
                        and $after.dataplane.udp.send_datagrams > $before.dataplane.udp.send_datagrams
                        and $after.dataplane.udp.recv_datagrams > $before.dataplane.udp.recv_datagrams
                    ' "$raw.before$side.metrics.json" "$raw.after$side.metrics.json" >/dev/null || no_relay=false
                done
            fi
            printf '{"direct_at_end":%s,"no_relay_observed":%s}\n' "$direct" "$no_relay" >"$raw.path.json"
            info "completed $name run $repeat (direct at end: $direct, no relay observed: $no_relay)"
            if [ "${FIP6_BENCH_REQUIRE_ZERO_LOSS:-0}" = 1 ]; then
                strict_failed=0
                if [ "$direct" != true ] || [ "$no_relay" != true ]; then
                    info "$name run $repeat failed direct-path/no-relay acceptance"
                    strict_failed=1
                fi
                if ! jq -e '
                    .icmp.sent > 0 and .icmp.lost == 0 and
                    (.udp.sent == null or (.udp.sent > 0 and .udp.send_receive_gap == 0 and .udp.sequence_loss == 0)) and
                    (.tcp.retransmits == null or .tcp.retransmits == 0) and
                    .udp_rcvbuf_errors == 0
                ' "$raw.loss.json" >/dev/null; then
                    info "$name run $repeat packet-loss/retransmit check failed: $(jq -c '{tcp,udp_rcvbuf_errors,icmp,udp}' "$raw.loss.json")"
                    strict_failed=1
                fi
                if ! no_new_dataplane_drops "$raw"; then
                    info "$name run $repeat kernel/qdisc/dataplane-drop check failed"
                    strict_failed=1
                fi
                [ "$strict_failed" -eq 0 ] || acceptance_failed=1
            fi
        done
    done
    cat /proc/loadavg >"$WORK/load.after"
    [ "$acceptance_failed" -eq 0 ] || fail "direct-path zero-loss check failed"
}

main() {
    [ "$(id -u)" -eq 0 ] || fail "root is required for network namespaces and TUN devices"
    require_tools
    if [ -n "${FIP6_BENCH_RUNS:-}" ]; then
        [[ "$FIP6_BENCH_RUNS" =~ ^[1-9][0-9]*$ ]] || fail "invalid diagnostic repetition count"
        [[ "${FIP6_BENCH_DURATION:-10}" =~ ^[1-9][0-9]*$ ]] || fail "invalid diagnostic duration"
        if [ "${FIP6_BENCH_REQUIRE_ZERO_LOSS:-0}" = 1 ] && [ "$BENCH_IMPL" = fuckipv6 ]; then
            [ "${FIP6_BENCH_METRICS:-0}" = 1 ] || fail "the direct-path zero-loss check requires FIP6_BENCH_METRICS=1"
        fi
    fi
    case "$BENCH_IMPL" in
        fuckipv6) [ -x "$BIN" ] || fail "missing release binary: $BIN (run cargo build --release)" ;;
        wireguard-go)
            [ -n "${FIP6_BENCH_RUNS:-}" ] || fail "wireguard-go requires FIP6_BENCH_RUNS"
            [ -x "$WG_GO_BIN" ] || fail "set WG_GO_BIN to the wireguard-go executable"
            ;;
        *) fail "unknown diagnostic implementation: $BENCH_IMPL" ;;
    esac

    if ip netns list | grep -Eq "^($NSH|$NS1|$NS2)([[:space:]]|$)"; then
        fail "refusing to replace existing netns $NSH/$NS1/$NS2"
    fi
    if ip link show "$VH1" >/dev/null 2>&1 || ip link show "$VH2" >/dev/null 2>&1; then
        fail "refusing to replace existing veth $VH1/$VH2"
    fi
    local port
    for port in "$HOST_PORT" "$RELAY_PORT" "$WEBUI_HOST" "$WEBUI1" "$WEBUI2"; do
        if ss -H -lntu | awk '{print $5}' | grep -Eq "[:.]$port$"; then
            fail "host port $port is already in use"
        fi
    done

    mkdir -m 0700 "$WORK"
    trap cleanup EXIT INT TERM
    cat >"$WORK/tcp_echo_server.py" <<'PY'
import socket
import sys
import threading

family = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
address, port = sys.argv[2], int(sys.argv[3])


def serve_client(connection):
    with connection:
        while True:
            data = connection.recv(65536)
            if not data:
                return
            connection.sendall(data)


with socket.socket(family, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    listener.bind((address, port))
    listener.listen(16)
    while True:
        connection, _ = listener.accept()
        threading.Thread(target=serve_client, args=(connection,), daemon=True).start()
PY
    cat >"$WORK/udp_echo_server.py" <<'PY'
import socket
import sys

family = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
address, port = sys.argv[2], int(sys.argv[3])

with socket.socket(family, socket.SOCK_DGRAM) as listener:
    listener.bind((address, port))
    while True:
        data, peer = listener.recvfrom(65536)
        listener.sendto(data, peer)
PY
    cat >"$WORK/tcp_echo_client.py" <<'PY'
import hashlib
import json
import socket
import sys
import time

address, port, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
payload = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
started = time.monotonic()
with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM) as stream:
    stream.settimeout(10)
    stream.connect((address, port))
    stream.sendall(payload)
    stream.shutdown(socket.SHUT_WR)
    chunks = []
    while True:
        chunk = stream.recv(65536)
        if not chunk:
            break
        chunks.append(chunk)
received = b"".join(chunks)
result = {
    "ok": received == payload,
    "bytes": len(received),
    "sha256": hashlib.sha256(received).hexdigest(),
    "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
}
print(json.dumps(result))
raise SystemExit(0 if result["ok"] else 1)
PY
    cat >"$WORK/udp_echo_client.py" <<'PY'
import hashlib
import json
import socket
import sys
import time

address, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as stream:
    stream.settimeout(2)
    received = []
    started = time.monotonic()
    for sequence in range(count):
        payload = f"W12-UDP-{sequence:04d}-".encode() + bytes([sequence % 256]) * 1000
        stream.sendto(payload, (address, port))
        data, _ = stream.recvfrom(65536)
        if data != payload:
            raise RuntimeError(f"UDP reply {sequence} did not match")
        received.append(sequence)
result = {
    "ok": len(received) == count,
    "datagrams": len(received),
    "sha256": hashlib.sha256(bytes(received)).hexdigest(),
    "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
}
print(json.dumps(result))
raise SystemExit(0 if result["ok"] else 1)
PY
    info "workdir=$WORK"
    local benchmark_binary=$BIN
    if [ "$BENCH_IMPL" = wireguard-go ]; then
        benchmark_binary=$WG_GO_BIN
    fi
    info "runner_commit=$(git -C "$ROOT" rev-parse HEAD) binary_sha256=$(sha256sum "$benchmark_binary" | awk '{print $1}')"
    info "topology: routed underlay in $NSH via 10.78.{1,2}.1; node1 netns 10.78.1.2; node2 netns 10.78.2.2"

    ip rule show >"$WORK/host-ip-rule.before"
    ip -6 rule show >"$WORK/host-ip6-rule.before"
    ip route show default >"$WORK/host-default-route.before"

    info "creating routed veth underlay and isolated node namespaces"
    local i ns vh vn
    ip netns add "$NSH"
    ip netns exec "$NSH" ip link set lo up
    ip netns exec "$NSH" sysctl -qw net.ipv4.ip_forward=1
    for i in 1 2; do
        ns="w12pinv$i"
        vh="w12pi${i}h"
        vn="w12pi${i}n"
        ip netns add "$ns"
        ip link add "$vh" type veth peer name "$vn"
        ip link set "$vn" netns "$ns"
        ip link set "$vh" netns "$NSH"
        ip netns exec "$NSH" ip addr add "10.78.$i.1/24" dev "$vh"
        ip netns exec "$NSH" ip link set "$vh" up
        ip netns exec "$ns" ip link set lo up
        ip netns exec "$ns" ip addr add "10.78.$i.2/24" dev "$vn"
        ip netns exec "$ns" ip link set "$vn" up
        ip netns exec "$ns" ip route add default via "10.78.$i.1"
    done

    if [ "$BENCH_IMPL" = wireguard-go ]; then
        start_wireguard_go_diagnostic
        run_dataplane_diagnostic
        return
    fi

    local node_log=debug
    local -a benchmark_pin_host=() benchmark_pin_node1=() benchmark_pin_node2=()
    if [ -n "${FIP6_BENCH_RUNS:-}" ]; then
        node_log=info
        benchmark_pin_host=(taskset -c "$BENCH_COORDINATOR_CPU")
        benchmark_pin_node1=(taskset -c "$BENCH_NODE1_CPUS")
        benchmark_pin_node2=(taskset -c "$BENCH_NODE2_CPUS")
    fi
    local common_clean_env=(env -u DISPLAY -u WAYLAND_DISPLAY -u XDG_SESSION_TYPE -u XDG_CURRENT_DESKTOP -u DESKTOP_SESSION)
    local host_env=("${common_clean_env[@]}" HOME="$WORK/host/home" XDG_CONFIG_HOME="$WORK/host/xdg"
        FUCKIPV6_RUNTIME_DIR="$WORK/host/run" FUCKIPV6_CONFIG_DIR="$WORK/host/config")
    local node1_env=("${common_clean_env[@]}" HOME="$WORK/node1/home" XDG_CONFIG_HOME="$WORK/node1/xdg"
        FUCKIPV6_RUNTIME_DIR="$WORK/node1/run" FUCKIPV6_CONFIG_DIR="$WORK/node1/config")
    local node2_env=("${common_clean_env[@]}" HOME="$WORK/node2/home" XDG_CONFIG_HOME="$WORK/node2/xdg"
        FUCKIPV6_RUNTIME_DIR="$WORK/node2/run" FUCKIPV6_CONFIG_DIR="$WORK/node2/config")
    local rejected_env=("${common_clean_env[@]}" HOME="$WORK/rejected/home" XDG_CONFIG_HOME="$WORK/rejected/xdg"
        FUCKIPV6_RUNTIME_DIR="$WORK/rejected/run" FUCKIPV6_CONFIG_DIR="$WORK/rejected/config")
    mkdir -p "$WORK"/{host,node1,node2,rejected}/{home,xdg,run,config}
    write_ipc_client
    SOCKET_NS["$WORK/host/run/node.sock"]="$NSH"
    local headless_state="$WORK/no-desktop"
    local headless_exec="$headless_state/exec-headless"
    mkdir -p "$headless_state/run-user" "$headless_state/x11"
    cat >"$headless_exec" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
state=$1
shift
exec unshare --mount --propagation private bash -c '
    set -Eeuo pipefail
    mount --bind "$1" /run/user
    mount --bind "$2" /tmp/.X11-unix
    shift 2
    exec "$@"
' bash "$state/run-user" "$state/x11" "$@"
SH
    chmod +x "$headless_exec"

    info "starting Coordinator in isolated netns with its owner membership active"
    "$headless_exec" "$headless_state" ip netns exec "$NSH" "${benchmark_pin_host[@]}" "${host_env[@]}" RUST_LOG="$node_log" "$BIN" host \
        --name "$NETWORK" --port "$HOST_PORT" --relay-port "$RELAY_PORT" \
        --external-host 10.78.1.1 --headless --webui-port "$WEBUI_HOST" \
        >"$WORK/host/host.log" 2>&1 &
    HPID=$!

    : >"$WORK/ticket.txt"
    for i in $(seq 1 60); do
        perl -pe 's/\e\[[0-9;]*[A-Za-z]//g; s/[\x00-\x08\x0b-\x1f\x7f]//g' "$WORK/host/host.log" \
            | grep -oE 'fk://[^[:space:]]+' | tail -1 >"$WORK/ticket.txt" || true
        [ "$(wc -c <"$WORK/ticket.txt")" -gt 20 ] && break
        sleep 1
    done
    [ "$(wc -c <"$WORK/ticket.txt")" -gt 20 ] || { tail -160 "$WORK/host/host.log" >&2 || true; fail "Coordinator did not emit a ticket"; }
    TICKET=$(<"$WORK/ticket.txt")
    HOST_SOCK="$WORK/host/run/node.sock"
    wait_for_socket "$HOST_SOCK" 60 || { tail -160 "$WORK/host/host.log" >&2 || true; fail "host node.sock did not appear"; }
    NETWORK_JSON="$WORK/host/config/$NETWORK/network.json"
    wait_for_file "$NETWORK_JSON" 60 || fail "authoritative network record did not appear"
    NETWORK_ID=$(jq -r '.network_id // empty' "$NETWORK_JSON")
    HOST_NODE_ID=$(jq -r '.owner // empty' "$NETWORK_JSON")
    [ -n "$NETWORK_ID" ] && [ -n "$HOST_NODE_ID" ] || fail "network record lacks network_id or owner"
    [ "$(jq -r '.join_mode' "$NETWORK_JSON")" = invite_only ] || fail "acceptance network is not InviteOnly"
    cp "$NETWORK_JSON" "$WORK/network-before.json"
    info "network_id=$NETWORK_ID owner=$HOST_NODE_ID join_mode=invite_only"
    wait_for_network_online "$HOST_SOCK" "$WORK/host-online.json" 90 || {
        tail -220 "$WORK/host/host.log" >&2 || true
        fail "Coordinator owner network did not become online"
    }
    jq -e --arg n "$NETWORK" '
        .data.configuration.networks[]? | select(.network_name==$n)
        | select(.exit_node == null and .routing_mode == "mesh_only" and .exit_node_enabled == false)
    ' "$WORK/host-online.json" >/dev/null || fail "Coordinator owner is not running mesh_only without an Exit Node"
    bootstrap_coordinator_governance "$HOST_SOCK" "$NETWORK" "$HOST_NODE_ID"

    info "starting two empty nodes in separate netns"
    "$headless_exec" "$headless_state" ip netns exec "$NS1" "${benchmark_pin_node1[@]}" "${node1_env[@]}" RUST_LOG="$node_log" "$BIN" --headless --webui-port "$WEBUI1" \
        >"$WORK/node1/node.log" 2>&1 &
    N1PID=$!
    "$headless_exec" "$headless_state" ip netns exec "$NS2" "${benchmark_pin_node2[@]}" "${node2_env[@]}" RUST_LOG="$node_log" "$BIN" --headless --webui-port "$WEBUI2" \
        >"$WORK/node2/node.log" 2>&1 &
    N2PID=$!
    NODE1_SOCK="$WORK/node1/run/node.sock"
    NODE2_SOCK="$WORK/node2/run/node.sock"
    SOCKET_NS["$HOST_SOCK"]="$NSH"
    SOCKET_NS["$NODE1_SOCK"]="$NS1"
    SOCKET_NS["$NODE2_SOCK"]="$NS2"
    wait_for_socket "$NODE1_SOCK" 60 || { tail -160 "$WORK/node1/node.log" >&2 || true; fail "node1 socket did not appear"; }
    wait_for_socket "$NODE2_SOCK" 60 || { tail -160 "$WORK/node2/node.log" >&2 || true; fail "node2 socket did not appear"; }
    if [ -n "${FIP6_BENCH_RUNS:-}" ]; then
        capture_node_affinity || fail "failed to capture benchmark node CPU affinity"
    fi
    snapshot_to "$NODE1_SOCK" "$WORK/node1-identity.json"
    snapshot_to "$NODE2_SOCK" "$WORK/node2-identity.json"
    NODE1_ID=$(jq -r '.data.identity.node_id // empty' "$WORK/node1-identity.json")
    NODE2_ID=$(jq -r '.data.identity.node_id // empty' "$WORK/node2-identity.json")
    [ -n "$NODE1_ID" ] && [ -n "$NODE2_ID" ] && [ "$NODE1_ID" != "$NODE2_ID" ] || fail "failed to obtain two distinct node identities"
    info "node1_id=$NODE1_ID"
    info "node2_id=$NODE2_ID"

    info "negative integration check: fk:// location ticket must not authorize InviteOnly membership"
    set +e
    timeout --kill-after=5s 60s "$headless_exec" "$headless_state" ip netns exec "$NS1" "${rejected_env[@]}" RUST_LOG="$node_log" "$BIN" join "$TICKET" \
        --name "$NETWORK" --start --headless --webui-port 18983 \
        >"$WORK/rejected/join.log" 2>&1
    REJECT_RC=$?
    set -e
    [ "$REJECT_RC" -ne 0 ] || fail "fk:// location ticket unexpectedly joined an InviteOnly network"
    (grep -q '仅接受正式邀请' "$WORK/rejected/join.log" || grep -q 'invite_only' "$WORK/rejected/join.log") \
        || { tail -160 "$WORK/rejected/join.log" >&2 || true; fail "rejection did not report invite_only semantics"; }
    cmp -s "$WORK/network-before.json" "$NETWORK_JSON" || fail "rejected fk:// join mutated authoritative membership"
    info "fk:// rejection confirmed; authoritative roster unchanged"

    if [ -n "${FIP6_BENCH_CRYPTO_WORKERS:-}" ] || [ -n "${FIP6_BENCH_INBOUND_QUEUE_CAPACITY:-}" ]; then
        if [ -n "${FIP6_BENCH_CRYPTO_WORKERS:-}" ]; then
            [[ "$FIP6_BENCH_CRYPTO_WORKERS" =~ ^[1-9][0-9]*$ ]] \
                && [ "$FIP6_BENCH_CRYPTO_WORKERS" -le 256 ] \
                || fail "FIP6_BENCH_CRYPTO_WORKERS must be in 1..=256"
        fi
        if [ -n "${FIP6_BENCH_INBOUND_QUEUE_CAPACITY:-}" ]; then
            [[ "$FIP6_BENCH_INBOUND_QUEUE_CAPACITY" =~ ^[1-9][0-9]*$ ]] \
                && [ "$FIP6_BENCH_INBOUND_QUEUE_CAPACITY" -le 65536 ] \
                || fail "FIP6_BENCH_INBOUND_QUEUE_CAPACITY must be in 1..=65536"
        fi
        info "preparing offline dataplane configs before formal invitation redemption"
        configure_benchmark_dataplane 1 "$NODE1_SOCK" "${FIP6_BENCH_CRYPTO_WORKERS:-}" "${FIP6_BENCH_INBOUND_QUEUE_CAPACITY:-}"
        configure_benchmark_dataplane 2 "$NODE2_SOCK" "${FIP6_BENCH_CRYPTO_WORKERS:-}" "${FIP6_BENCH_INBOUND_QUEUE_CAPACITY:-}"
    fi

    info "creating a formal max_uses=2 invitation through the host node command bus"
    local create_command preview_command redeem_command
    create_command=$(jq -cn --arg network "$NETWORK_ID" \
        '{command:"create_invitation",payload:{network_id:$network,role:"member",capabilities:[],max_uses:2,expires_in_ms:3600000}}')
    ipc_command "$HOST_SOCK" "$create_command" >"$WORK/invitation-created.json"
    INVITE_CODE=$(jq -r '.data.code // empty' "$WORK/invitation-created.json")
    INVITATION_ID=$(jq -r '.data.status.invitation.invitation_id // empty' "$WORK/invitation-created.json")
    [ -n "$INVITE_CODE" ] && [ -n "$INVITATION_ID" ] || { cat "$WORK/invitation-created.json" >&2; fail "invitation creation returned no code/id"; }
    info "invitation_id=$INVITATION_ID max_uses=2"

    local coordinator_url="ws://10.78.1.1:$HOST_PORT"
    local now_ms revision preview_digest terms_hash
    info "node1: preview then redeem formal invitation"
    preview_command=$(jq -cn --arg network "$NETWORK_ID" --arg url "$coordinator_url" --arg code "$INVITE_CODE" \
        '{command:"preview_invitation",payload:{network_id:$network,coordinator_url:$url,code:$code}}')
    ipc_command "$NODE1_SOCK" "$preview_command" >"$WORK/node1-preview.json"
    revision=$(jq -r '.data.invitation_revision' "$WORK/node1-preview.json")
    preview_digest=$(jq -r '.data.preview_digest' "$WORK/node1-preview.json")
    terms_hash=$(jq -r '.data.terms_hash' "$WORK/node1-preview.json")
    jq -e '.data.can_accept == true' "$WORK/node1-preview.json" >/dev/null || fail "node1 invitation preview is not acceptable"
    now_ms=$(date +%s%3N)
    redeem_command=$(jq -cn --arg url "$coordinator_url" --arg network "$NETWORK_ID" --arg code "$INVITE_CODE" \
        --arg invitation "$INVITATION_ID" --arg digest "$preview_digest" --arg terms "$terms_hash" \
        --argjson revision "$revision" --argjson now "$now_ms" \
        '{command:"redeem_invitation",payload:{coordinator_url:$url,request:{network_id:$network,code:$code,invitation_id:$invitation,expected_invitation_revision:$revision,preview_digest:$digest,terms_hash:$terms,acknowledged_at_unix_ms:$now,exit_contribution_acknowledged:true}}}')
    ipc_command "$NODE1_SOCK" "$redeem_command" >"$WORK/node1-redeem.json"
    jq -e --arg id "$NODE1_ID" '.data.node_id == $id and .data.grants_permanent_membership == false' "$WORK/node1-redeem.json" >/dev/null \
        || fail "node1 redemption did not grant ordinary membership"

    info "node2: re-preview after node1 incremented invitation revision, then redeem"
    preview_command=$(jq -cn --arg network "$NETWORK_ID" --arg url "$coordinator_url" --arg code "$INVITE_CODE" \
        '{command:"preview_invitation",payload:{network_id:$network,coordinator_url:$url,code:$code}}')
    ipc_command "$NODE2_SOCK" "$preview_command" >"$WORK/node2-preview.json"
    revision=$(jq -r '.data.invitation_revision' "$WORK/node2-preview.json")
    preview_digest=$(jq -r '.data.preview_digest' "$WORK/node2-preview.json")
    terms_hash=$(jq -r '.data.terms_hash' "$WORK/node2-preview.json")
    jq -e '.data.can_accept == true' "$WORK/node2-preview.json" >/dev/null || fail "node2 invitation preview is not acceptable"
    now_ms=$(date +%s%3N)
    redeem_command=$(jq -cn --arg url "$coordinator_url" --arg network "$NETWORK_ID" --arg code "$INVITE_CODE" \
        --arg invitation "$INVITATION_ID" --arg digest "$preview_digest" --arg terms "$terms_hash" \
        --argjson revision "$revision" --argjson now "$now_ms" \
        '{command:"redeem_invitation",payload:{coordinator_url:$url,request:{network_id:$network,code:$code,invitation_id:$invitation,expected_invitation_revision:$revision,preview_digest:$digest,terms_hash:$terms,acknowledged_at_unix_ms:$now,exit_contribution_acknowledged:true}}}')
    ipc_command "$NODE2_SOCK" "$redeem_command" >"$WORK/node2-redeem.json"
    jq -e --arg id "$NODE2_ID" '.data.node_id == $id and .data.grants_permanent_membership == false' "$WORK/node2-redeem.json" >/dev/null \
        || fail "node2 redemption did not grant ordinary membership"

    info "waiting for active networks and authoritative roster admission"
    wait_for_network_online "$NODE1_SOCK" "$WORK/node1-online.json" 90 || {
        tail -220 "$WORK/node1/node.log" >&2 || true
        fail "node1 network did not become online"
    }
    wait_for_network_online "$NODE2_SOCK" "$WORK/node2-online.json" 90 || {
        tail -220 "$WORK/node2/node.log" >&2 || true
        fail "node2 network did not become online"
    }
    local i
    for ((i = 0; i < 60; i++)); do
        if jq -e --arg n1 "$NODE1_ID" --arg n2 "$NODE2_ID" \
            '(.members | index($n1)) != null and (.members | index($n2)) != null' "$NETWORK_JSON" >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    jq -e --arg n1 "$NODE1_ID" --arg n2 "$NODE2_ID" \
        '(.members | index($n1)) != null and (.members | index($n2)) != null' "$NETWORK_JSON" >/dev/null \
        || { jq '{owner,administrators,members,revision}' "$NETWORK_JSON" >&2; fail "authoritative roster did not admit both invitees"; }
    cp "$NETWORK_JSON" "$WORK/network-after-admission.json"
    jq '{owner,administrators,members,revision}' "$NETWORK_JSON" >"$WORK/network-roster.json"
    info "authoritative roster after formal redemption:"
    cat "$WORK/network-roster.json"

    IP1=$(jq -r --arg n "$NETWORK" '.data.networks[]? | select(.name==$n) | .assigned_ipv6 // empty' "$WORK/node1-online.json" | head -1)
    IP2=$(jq -r --arg n "$NETWORK" '.data.networks[]? | select(.name==$n) | .assigned_ipv6 // empty' "$WORK/node2-online.json" | head -1)
    IP1_V4=$(jq -r --arg n "$NETWORK" '.data.networks[]? | select(.name==$n) | .assigned_ipv4 // empty' "$WORK/node1-online.json" | head -1)
    IP2_V4=$(jq -r --arg n "$NETWORK" '.data.networks[]? | select(.name==$n) | .assigned_ipv4 // empty' "$WORK/node2-online.json" | head -1)
    TUN1=$(jq -r --arg n "$NETWORK" '.data.networks[]? | select(.name==$n) | .tun_name // empty' "$WORK/node1-online.json" | head -1)
    TUN2=$(jq -r --arg n "$NETWORK" '.data.networks[]? | select(.name==$n) | .tun_name // empty' "$WORK/node2-online.json" | head -1)
    [ -n "$IP1" ] && [ -n "$IP2" ] && [ "$IP1" != "$IP2" ] || fail "nodes did not receive distinct virtual IPv6 addresses"
    [ -n "$IP1_V4" ] && [ -n "$IP2_V4" ] && [ "$IP1_V4" != "$IP2_V4" ] || fail "nodes did not receive distinct virtual IPv4 addresses"
    [ -n "$TUN1" ] && [ -n "$TUN2" ] || fail "nodes did not expose their TUN interface names"
    info "virtual addresses: node1=$IP1/$IP1_V4 node2=$IP2/$IP2_V4 tun=$TUN1/$TUN2"

    jq -e --arg n "$NETWORK" '
        .data.configuration.networks[]? | select(.network_name==$n)
        | select(.exit_node == null and .routing_mode == "mesh_only" and .exit_node_enabled == false)
    ' "$WORK/node1-online.json" >/dev/null || fail "node1 is not running mesh_only without an Exit Node"
    jq -e --arg n "$NETWORK" '
        .data.configuration.networks[]? | select(.network_name==$n)
        | select(.exit_node == null and .routing_mode == "mesh_only" and .exit_node_enabled == false)
    ' "$WORK/node2-online.json" >/dev/null || fail "node2 is not running mesh_only without an Exit Node"

    info "waiting for direct P2P discovery and health"
    wait_for_peer "$NODE1_SOCK" "$WORK/node1-before-ping.json" "$IP2" 90 || {
        jq '.data.peers' "$WORK/node1-online.json" >&2 || true
        fail "node1 did not report node2 as active/healthy P2P peer"
    }
    wait_for_peer "$NODE2_SOCK" "$WORK/node2-before-ping.json" "$IP1" 90 || {
        jq '.data.peers' "$WORK/node2-online.json" >&2 || true
        fail "node2 did not report node1 as active/healthy P2P peer"
    }
    assert_target_peer "$WORK/node1-before-ping.json" "$IP2" "10.78.2.2:" node1
    assert_target_peer "$WORK/node2-before-ping.json" "$IP1" "10.78.1.2:" node2

    if [ -n "${FIP6_BENCH_RUNS:-}" ]; then
        run_dataplane_diagnostic
        return
    fi

    info "starting TCP and UDP echo services on both virtual interfaces"
    ip netns exec "$NS1" python3 "$WORK/tcp_echo_server.py" 6 "$IP1" "$TCP_ECHO_PORT" >"$WORK/tcp-echo1.log" 2>&1 &
    TCP_ECHO1_PID=$!
    ip netns exec "$NS1" python3 "$WORK/udp_echo_server.py" 6 "$IP1" "$UDP_ECHO_PORT" >"$WORK/udp-echo1.log" 2>&1 &
    UDP_ECHO1_PID=$!
    ip netns exec "$NS2" python3 "$WORK/tcp_echo_server.py" 6 "$IP2" "$TCP_ECHO_PORT" >"$WORK/tcp-echo2.log" 2>&1 &
    TCP_ECHO2_PID=$!
    ip netns exec "$NS2" python3 "$WORK/udp_echo_server.py" 6 "$IP2" "$UDP_ECHO_PORT" >"$WORK/udp-echo2.log" 2>&1 &
    UDP_ECHO2_PID=$!
    wait_for_echo_port "$NS2" "$IP2" "$TCP_ECHO_PORT" node2
    wait_for_echo_port "$NS1" "$IP1" "$TCP_ECHO_PORT" node1
    local side ns ipv4
    for side in 1 2; do
        if [ "$side" -eq 1 ]; then ns=$NS1 ipv4=$IP1_V4; else ns=$NS2 ipv4=$IP2_V4; fi
        ip netns exec "$ns" python3 "$WORK/tcp_echo_server.py" 4 "$ipv4" "$TCP_ECHO_PORT" \
            >"$WORK/tcp-echo4-$side.log" 2>&1 &
        ECHO_V4_PIDS+=("$!")
        ip netns exec "$ns" python3 "$WORK/udp_echo_server.py" 4 "$ipv4" "$UDP_ECHO_PORT" \
            >"$WORK/udp-echo4-$side.log" 2>&1 &
        ECHO_V4_PIDS+=("$!")
        wait_for_echo_port "$ns" "$ipv4" "$TCP_ECHO_PORT" "node$side IPv4"
    done

    info "node1 route to node2:"
    ip netns exec "$NS1" ip -6 route get "$IP2" | tee "$WORK/node1-route-ipv6.txt"
    info "node2 route to node1:"
    ip netns exec "$NS2" ip -6 route get "$IP1" | tee "$WORK/node2-route-ipv6.txt"
    ip netns exec "$NS1" ip route get "$IP2_V4" | tee "$WORK/node1-route-ipv4.txt"
    ip netns exec "$NS2" ip route get "$IP1_V4" | tee "$WORK/node2-route-ipv4.txt"

    ip netns exec "$NS1" ip -6 route show exact "$IP2/128" >"$WORK/node1-exact-ipv6.txt"
    ip netns exec "$NS2" ip -6 route show exact "$IP1/128" >"$WORK/node2-exact-ipv6.txt"
    ip netns exec "$NS1" ip route show exact "$IP2_V4/32" >"$WORK/node1-exact-ipv4.txt"
    ip netns exec "$NS2" ip route show exact "$IP1_V4/32" >"$WORK/node2-exact-ipv4.txt"
    grep -Eq "dev $TUN1([[:space:]]|$)" "$WORK/node1-exact-ipv6.txt" \
        || fail "node1 lacks the exact IPv6 peer route through $TUN1"
    grep -Eq "dev $TUN2([[:space:]]|$)" "$WORK/node2-exact-ipv6.txt" \
        || fail "node2 lacks the exact IPv6 peer route through $TUN2"
    grep -Eq "dev $TUN1([[:space:]]|$)" "$WORK/node1-exact-ipv4.txt" \
        || fail "node1 lacks the exact IPv4 peer route through $TUN1"
    grep -Eq "dev $TUN2([[:space:]]|$)" "$WORK/node2-exact-ipv4.txt" \
        || fail "node2 lacks the exact IPv4 peer route through $TUN2"

    info "capturing only the private veth underlay during ping"
    ip netns exec "$NSH" tcpdump -ni "$VH1" -nn -vvv -l 'udp' >"$WORK/tcpdump1.log" 2>&1 &
    TCPDUMP1_PID=$!
    ip netns exec "$NSH" tcpdump -ni "$VH2" -nn -vvv -l 'udp' >"$WORK/tcpdump2.log" 2>&1 &
    TCPDUMP2_PID=$!
    ip netns exec "$NS1" tcpdump -ni "$TUN1" -nn -vvv -l 'tcp or udp' >"$WORK/tun1.log" 2>&1 &
    TCPDUMP_TUN1_PID=$!
    ip netns exec "$NS2" tcpdump -ni "$TUN2" -nn -vvv -l 'tcp or udp' >"$WORK/tun2.log" 2>&1 &
    TCPDUMP_TUN2_PID=$!
    sleep 1

    info "ping node1 -> node2 (5 packets)"
    set +e
    ip netns exec "$NS1" env LC_ALL=C ping -6 -c 5 -W 2 -i 0.3 "$IP2" >"$WORK/ping12.log" 2>&1
    PING12_RC=$?
    set -e
    cat "$WORK/ping12.log"

    info "ping node2 -> node1 (5 packets)"
    set +e
    ip netns exec "$NS2" env LC_ALL=C ping -6 -c 5 -W 2 -i 0.3 "$IP1" >"$WORK/ping21.log" 2>&1
    PING21_RC=$?
    set -e
    cat "$WORK/ping21.log"

    info "node1 -> node2 TCP echo: 262144 bytes over virtual IPv6"
    run_tcp_echo_test "$NS1" "$IP2" node1-to-node2
    info "node2 -> node1 TCP echo: 262144 bytes over virtual IPv6"
    run_tcp_echo_test "$NS2" "$IP1" node2-to-node1
    info "node1 -> node2 UDP echo: 64 datagrams over virtual IPv6"
    run_udp_echo_test "$NS1" "$IP2" node1-to-node2
    info "node2 -> node1 UDP echo: 64 datagrams over virtual IPv6"
    run_udp_echo_test "$NS2" "$IP1" node2-to-node1

    info "bidirectional TCP and UDP echo over virtual IPv4"
    run_tcp_echo_test "$NS1" "$IP2_V4" node1-to-node2-ipv4
    run_tcp_echo_test "$NS2" "$IP1_V4" node2-to-node1-ipv4
    run_udp_echo_test "$NS1" "$IP2_V4" node1-to-node2-ipv4
    run_udp_echo_test "$NS2" "$IP1_V4" node2-to-node1-ipv4

    if [ "${FIP6_VERIFY_UDP_SEGMENT:-0}" = 1 ]; then
        info "verifying UDP_SEGMENT echo with a short final datagram on IPv4 and IPv6"
        verify_udp_segmentation "$NS1" "$IP2" node1-to-node2
        verify_udp_segmentation "$NS2" "$IP1" node2-to-node1
        verify_udp_segmentation "$NS1" "$IP2_V4" node1-to-node2-ipv4
        verify_udp_segmentation "$NS2" "$IP1_V4" node2-to-node1-ipv4
    fi

    info "MTU boundary checks on the 1280-byte virtual interface"
    ip netns exec "$NS1" env LC_ALL=C ping -6 -M do -s 1232 -c 1 -W 2 "$IP2" >"$WORK/mtu-ipv6-ok.log" 2>&1 \
        || fail "IPv6 packet at the 1280-byte MTU boundary failed"
    if ip netns exec "$NS1" env LC_ALL=C ping -6 -M do -s 1233 -c 1 -W 2 "$IP2" >"$WORK/mtu-ipv6-too-big.log" 2>&1; then
        fail "IPv6 packet above the virtual MTU unexpectedly succeeded"
    fi
    ip netns exec "$NS1" env LC_ALL=C ping -4 -M do -s 1252 -c 1 -W 2 "$IP2_V4" >"$WORK/mtu-ipv4-ok.log" 2>&1 \
        || fail "IPv4 packet at the 1280-byte MTU boundary failed"
    if ip netns exec "$NS1" env LC_ALL=C ping -4 -M do -s 1253 -c 1 -W 2 "$IP2_V4" >"$WORK/mtu-ipv4-too-big.log" 2>&1; then
        fail "IPv4 packet above the virtual MTU unexpectedly succeeded"
    fi

    sleep 2
    kill_pid_checked "$TCPDUMP1_PID" TERM
    kill_pid_checked "$TCPDUMP2_PID" TERM
    wait "$TCPDUMP1_PID" 2>/dev/null || true
    wait "$TCPDUMP2_PID" 2>/dev/null || true
    kill_pid_checked "$TCPDUMP_TUN1_PID" TERM
    kill_pid_checked "$TCPDUMP_TUN2_PID" TERM
    wait "$TCPDUMP_TUN1_PID" 2>/dev/null || true
    wait "$TCPDUMP_TUN2_PID" 2>/dev/null || true
    TCPDUMP1_PID=""
    TCPDUMP2_PID=""
    TCPDUMP_TUN1_PID=""
    TCPDUMP_TUN2_PID=""

    [ "$PING12_RC" -eq 0 ] || fail "node1 -> node2 ping failed"
    [ "$PING21_RC" -eq 0 ] || fail "node2 -> node1 ping failed"
    grep -q ' 5 received' "$WORK/ping12.log" || fail "node1 -> node2 did not receive all 5 replies"
    grep -q ' 5 received' "$WORK/ping21.log" || fail "node2 -> node1 did not receive all 5 replies"

    snapshot_to "$NODE1_SOCK" "$WORK/node1-after-immediate.json"
    snapshot_to "$NODE2_SOCK" "$WORK/node2-after-immediate.json"
    assert_peer_traffic "$WORK/node1-after-immediate.json" "$IP2" node1-after-immediate
    assert_peer_traffic "$WORK/node2-after-immediate.json" "$IP1" node2-after-immediate

    info "waiting for P2P health to settle after the traffic burst"
    wait_for_peer "$NODE1_SOCK" "$WORK/node1-settled.json" "$IP2" 30 || {
        jq '.data.peers' "$WORK/node1-after-immediate.json" >&2 || true
        fail "node1 direct P2P peer did not recover to active/healthy"
    }
    wait_for_peer "$NODE2_SOCK" "$WORK/node2-settled.json" "$IP1" 30 || {
        jq '.data.peers' "$WORK/node2-after-immediate.json" >&2 || true
        fail "node2 direct P2P peer did not recover to active/healthy"
    }
    assert_target_peer "$WORK/node1-settled.json" "$IP2" "10.78.2.2:" node1-settled
    assert_target_peer "$WORK/node2-settled.json" "$IP1" "10.78.1.2:" node2-settled

    grep -Eq '10\.78\.1\.2.*> 10\.78\.2\.2|10\.78\.2\.2.*> 10\.78\.1\.2' "$WORK/tcpdump1.log" \
        || { sed -n '1,200p' "$WORK/tcpdump1.log" >&2; fail "veth1 capture did not contain direct private-underlay UDP"; }
    grep -Eq '10\.78\.2\.2.*> 10\.78\.1\.2|10\.78\.1\.2.*> 10\.78\.2\.2' "$WORK/tcpdump2.log" \
        || { sed -n '1,200p' "$WORK/tcpdump2.log" >&2; fail "veth2 capture did not contain direct private-underlay UDP"; }
    grep -Eq "$IP1\\.[0-9]+ > $IP2\\.$TCP_ECHO_PORT:" "$WORK/tun1.log" \
        || { sed -n '1,240p' "$WORK/tun1.log" >&2; fail "node1 TUN capture did not contain TCP traffic from node1 to node2"; }
    grep -Eq "$IP2\\.[0-9]+ > $IP1\\.$TCP_ECHO_PORT:" "$WORK/tun2.log" \
        || { sed -n '1,240p' "$WORK/tun2.log" >&2; fail "node2 TUN capture did not contain TCP traffic from node2 to node1"; }
    grep -Eq "$IP1\\.[0-9]+ > $IP2\\.$UDP_ECHO_PORT:" "$WORK/tun1.log" \
        || { sed -n '1,240p' "$WORK/tun1.log" >&2; fail "node1 TUN capture did not contain UDP traffic from node1 to node2"; }
    grep -Eq "$IP2\\.[0-9]+ > $IP1\\.$UDP_ECHO_PORT:" "$WORK/tun2.log" \
        || { sed -n '1,240p' "$WORK/tun2.log" >&2; fail "node2 TUN capture did not contain UDP traffic from node2 to node1"; }

    if [ "${W7_VERIFY_TUN_REBUILD:-0}" = 1 ]; then
        verify_tun_rebuild "$NODE1_SOCK" "$NS1" "$TUN1" "$IP2_V4" "$IP2"
    fi

    ip rule show >"$WORK/host-ip-rule.after"
    ip -6 rule show >"$WORK/host-ip6-rule.after"
    ip route show default >"$WORK/host-default-route.after"
    cmp -s "$WORK/host-ip-rule.before" "$WORK/host-ip-rule.after" || fail "host IPv4 policy rules changed"
    cmp -s "$WORK/host-ip6-rule.before" "$WORK/host-ip6-rule.after" || fail "host IPv6 policy rules changed"
    cmp -s "$WORK/host-default-route.before" "$WORK/host-default-route.after" || fail "host default route changed"

    jq --arg ip "$IP2" '.data.peers[]? | select(.virtual_ipv6==$ip) | {virtual_ipv6,online,p2p_active,p2p_healthy,endpoints,traffic}' \
        "$WORK/node1-settled.json" >"$WORK/node1-peer-summary.json"
    jq --arg ip "$IP1" '.data.peers[]? | select(.virtual_ipv6==$ip) | {virtual_ipv6,online,p2p_active,p2p_healthy,endpoints,traffic}' \
        "$WORK/node2-settled.json" >"$WORK/node2-peer-summary.json"
    printf '[SUMMARY node1 peer]\n'; cat "$WORK/node1-peer-summary.json"
    printf '[SUMMARY node2 peer]\n'; cat "$WORK/node2-peer-summary.json"
    printf '[SUMMARY ping12]\n'; tail -4 "$WORK/ping12.log"
    printf '[SUMMARY ping21]\n'; tail -4 "$WORK/ping21.log"
    printf '[SUMMARY node1 -> node2 TCP]\n'; cat "$WORK/node1-to-node2-tcp.json"
    printf '[SUMMARY node2 -> node1 TCP]\n'; cat "$WORK/node2-to-node1-tcp.json"
    printf '[SUMMARY node1 -> node2 UDP]\n'; cat "$WORK/node1-to-node2-udp.json"
    printf '[SUMMARY node2 -> node1 UDP]\n'; cat "$WORK/node2-to-node1-udp.json"
    printf '[SUMMARY MTU boundary]\n'
    tail -2 "$WORK/mtu-ipv6-ok.log"
    tail -2 "$WORK/mtu-ipv4-ok.log"
    printf '[SUMMARY direct UDP samples]\n'
    grep -E '10\.78\.[12]\.2' "$WORK/tcpdump1.log" | head -3 || true
    grep -E '10\.78\.[12]\.2' "$WORK/tcpdump2.log" | head -3 || true

    info "PASS: direct P2P carried bidirectional ICMP, TCP and UDP; virtual MTU boundaries are enforced"
    info "result: formal invitation admission and the private veth data path are working"
}

main "$@"
