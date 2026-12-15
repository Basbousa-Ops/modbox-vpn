"""Live localhost socket integration tests for LAN Proxy & Bandwidth Limiter, plus Registry isolation."""

import shutil
import socket
import threading
import time
from pathlib import Path

from core.registry import AppContext, ModuleRegistry
from modules.bandwidth_limiter import BandwidthLimiterModule
from modules.lan_proxy import LanProxyModule


def _start_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def _serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    conn.sendall(data)

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv, port, stop


def test_lan_proxy_forwards_and_blocks_client(tmp_path):
    echo_srv, echo_port, stop_echo = _start_echo_server()
    ctx = AppContext(tmp_path)
    lan = LanProxyModule(ctx, {"id": "lan_proxy", "name": "LAN Proxy"})
    try:
        res = lan.start_gateway(port=0, upstream_port=echo_port)
        assert res["ok"] is True
        lan_port = res["port"]

        with socket.create_connection(("127.0.0.1", lan_port), timeout=2) as s:
            s.sendall(b"hello-modbox-lan")
            assert s.recv(64) == b"hello-modbox-lan"

        st = lan.get_state()
        assert any(c["ip"] == "127.0.0.1" and c["bytes_down"] >= 16 for c in st["clients"])

        # Block 127.0.0.1 and verify connection is immediately closed/aborted
        lan.set_client_blocked("127.0.0.1", True)
        with socket.create_connection(("127.0.0.1", lan_port), timeout=2) as s:
            s.settimeout(1.0)
            try:
                s.sendall(b"blocked")
                data = s.recv(64)
                assert data == b""
            except (ConnectionAbortedError, ConnectionResetError):
                pass
    finally:
        lan.on_shutdown()
        stop_echo.set()
        echo_srv.close()


def test_bandwidth_limiter_throttles_throughput(tmp_path):
    echo_srv, echo_port, stop_echo = _start_echo_server()
    ctx = AppContext(tmp_path)
    lim = BandwidthLimiterModule(ctx, {"id": "bandwidth_limiter", "name": "Limiter"})
    try:
        # Limit to 0.2 MB/s = 200 KB/s; sending 220 KB should take noticeably > 0.35s
        lim.add_rule("testapp.exe", rate=0.2, unit="MB/s")
        specs = lim.start_relays_for_upstream("127.0.0.1", echo_port)
        assert len(specs) == 1
        relay_port = specs[0]["port"]

        payload = b"X" * 200_000
        t0 = time.perf_counter()
        with socket.create_connection(("127.0.0.1", relay_port), timeout=5) as s:
            def _send():
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)

            st = threading.Thread(target=_send)
            st.start()
            received = bytearray()
            while len(received) < len(payload):
                chunk = s.recv(32768)
                if not chunk:
                    break
                received.extend(chunk)
            st.join()
        elapsed = time.perf_counter() - t0
        assert bytes(received) == payload
        assert elapsed >= 0.45, f"Expected throttling >=0.45s, got {elapsed:.3f}s"
    finally:
        lim.on_shutdown()
        stop_echo.set()
        echo_srv.close()


def test_global_bandwidth_limiter_throttles_and_chains_per_app(tmp_path):
    echo_srv, echo_port, stop_echo = _start_echo_server()
    ctx = AppContext(tmp_path)
    lim = BandwidthLimiterModule(ctx, {"id": "bandwidth_limiter", "name": "Limiter"})
    try:
        res = lim.set_global_limit(True, down_rate=0.25, up_rate=0.25, unit="MB/s")
        assert res["ok"] is True
        lim.add_rule("idm.exe", rate=50.0, unit="Mbps")
        specs = lim.start_relays_for_upstream("127.0.0.1", echo_port)
        assert len(specs) == 1
        cfg_in = {}
        lim.contribute_config(cfg_in)
        g_spec = cfg_in["global_limiter_relay"]
        assert g_spec is not None and g_spec["port"] > 0

        # Per-app relay (50 Mbps) chained into global relay (0.25 MB/s) must still respect global cap
        payload = b"G" * 180_000
        t0 = time.perf_counter()
        with socket.create_connection(("127.0.0.1", specs[0]["port"]), timeout=5) as s:
            def _send():
                s.sendall(payload)
                s.shutdown(socket.SHUT_WR)

            st = threading.Thread(target=_send)
            st.start()
            received = bytearray()
            while len(received) < len(payload):
                chunk = s.recv(32768)
                if not chunk:
                    break
                received.extend(chunk)
            st.join()
        elapsed = time.perf_counter() - t0
        assert bytes(received) == payload
        assert elapsed >= 0.40, f"Expected global cap throttling >=0.40s, got {elapsed:.3f}s"

        # Live update without reconnect
        upd = lim.set_global_limit(True, down_rate=25.0, up_rate=10.0, unit="Mbps")
        assert upd["ok"] is True and upd["live_updated"] is True
        assert lim.get_status()["global_active"] is True
    finally:
        lim.on_shutdown()
        stop_echo.set()
        echo_srv.close()


def test_registry_can_disable_every_optional_module_cleanly(tmp_path):
    src_features = Path(__file__).resolve().parent.parent / "features.json"
    shutil.copy(src_features, tmp_path / "features.json")
    ctx = AppContext(tmp_path)
    reg = ModuleRegistry(ctx)
    reg.load_enabled_modules()
    assert "configs" in reg.modules
    assert "split_tunnel" in reg.modules
    assert "kill_switch" in reg.modules

    # Disable every optional module and verify core still works cleanly
    for mod_id in ("split_tunnel", "traffic_stats", "bandwidth_limiter", "lan_proxy", "kill_switch", "live_logs", "windows_integration"):
        res = reg.set_module_enabled(mod_id, False)
        assert res["ok"] is True
        assert mod_id not in reg.modules

    # Core-required configs module refuses disable
    res_core = reg.set_module_enabled("configs", False)
    assert res_core["ok"] is False
    assert "configs" in reg.modules

    # Re-enable split_tunnel hot
    res_re = reg.set_module_enabled("split_tunnel", True)
    assert res_re["ok"] is True
    assert "split_tunnel" in reg.modules
    reg.shutdown_all()


def test_ssh_payload_relay_handshake_and_tunnel():
    from core.ssh_payload_relay import SshPayloadRelay, expand_payload_template

    steps = expand_payload_template(
        "GET / [protocol][crlf]Host: [sni][crlf][crlf][delay_split]CONNECT [host_port] [protocol][crlf][crlf]",
        target_host="ssh.example.com",
        target_port=22,
        sni="ea.com",
    )
    assert len(steps) == 2
    assert b"GET / HTTP/1.1\r\nHost: ea.com\r\n\r\n" == steps[0][0]
    assert steps[1][0] == b"CONNECT ssh.example.com:22 HTTP/1.1\r\n\r\n"
    assert steps[1][1] >= 0.05

    # Mock upstream proxy that reads HTTP payload, replies 101 Switching Protocols, then echoes SSH banner/data
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    proxy_port = srv.getsockname()[1]
    seen_req = bytearray()

    def _mock_proxy():
        conn, _ = srv.accept()
        with conn:
            req = conn.recv(4096)
            seen_req.extend(req)
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nSSH-2.0-Mock\r\n")
            while True:
                d = conn.recv(4096)
                if not d:
                    break
                conn.sendall(d)

    t = threading.Thread(target=_mock_proxy, daemon=True)
    t.start()

    relay = SshPayloadRelay(
        proxy_host="ws.example.com",
        proxy_port=proxy_port,
        target_host="ssh.example.com",
        target_port=22,
        payload="GET / HTTP/1.1[crlf]Host: [sni][crlf]Upgrade: websocket[crlf][crlf]",
        sni="ea.com",
        connect_host="127.0.0.1",
    )
    try:
        rport = relay.start()
        with socket.create_connection(("127.0.0.1", rport), timeout=3.0) as cli:
            banner = cli.recv(64)
            assert banner == b"SSH-2.0-Mock\r\n"
            cli.sendall(b"SSH-2.0-Client\r\n")
            echoed = cli.recv(64)
            assert echoed == b"SSH-2.0-Client\r\n"
        assert b"Host: ea.com\r\nUpgrade: websocket\r\n\r\n" in bytes(seen_req)
    finally:
        relay.stop()
        srv.close()


def test_limiter_fast_path_latency_and_29_6_mbps_cap(tmp_path):
    import statistics

    echo_srv, echo_port, stop_echo = _start_echo_server()
    ctx = AppContext(tmp_path)
    lim = BandwidthLimiterModule(ctx, {"id": "bandwidth_limiter", "name": "Limiter"})
    try:
        lim.set_global_limit(True, down_rate=29.6, up_rate=29.6, unit="Mbps")
        lim.on_before_connect(
            {"id": "p1", "name": "Node"},
            {"mixed_port": 12081, "clash_port": 19090, "tun_enabled": True},
        )
        cfg_in = {}
        lim.contribute_config(cfg_in)
        g_spec = cfg_in["global_limiter_relay"]
        assert g_spec is not None and g_spec["port"] > 0
        assert g_spec.get("upstream_port") not in (None, 12081, 19090)

        # Now start relay pointing at local echo server at 29.6 Mbps to verify both
        # sub-2ms fast-path ping-pong RTT and sustained <= 30 Mbps bulk cap.
        lim.stop_relays()
        lim._ensure_loop()
        from modules.bandwidth_limiter import _RelayServer, rate_to_bytes_per_sec
        import asyncio

        bps = rate_to_bytes_per_sec(29.6, "Mbps")
        relay = _RelayServer("__global__", "127.0.0.1", echo_port, bps, bps)
        relay_port = asyncio.run_coroutine_threadsafe(relay.start(), lim._loop).result(timeout=3.0)
        try:
            # 1. Small handshake/ping-pong RTT must stay sub-2ms via zero-lock fast-path
            rtts = []
            with socket.create_connection(("127.0.0.1", relay_port), timeout=3.0) as s:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                for _ in range(25):
                    t0 = time.perf_counter()
                    s.sendall(b"\x05\x01\x00" + b"X" * 64)
                    got = bytearray()
                    while len(got) < 67:
                        got.extend(s.recv(256))
                    rtts.append((time.perf_counter() - t0) * 1000.0)
            assert statistics.median(rtts) < 2.0, f"Fast-path relay RTT too high: {rtts}"

            # 2. Bulk stream (2.8 MB) at 29.6 Mbps (3.7 MB/s, 128 KB initial burst)
            # Remaining ~2.67 MB must be paced >= 0.55s
            bulk = b"B" * 2_800_000
            t0 = time.perf_counter()
            with socket.create_connection(("127.0.0.1", relay_port), timeout=10.0) as s:
                def _send():
                    s.sendall(bulk)
                    s.shutdown(socket.SHUT_WR)

                th = threading.Thread(target=_send)
                th.start()
                recvd = 0
                while recvd < len(bulk):
                    d = s.recv(65536)
                    if not d:
                        break
                    recvd += len(d)
                th.join()
            elapsed = time.perf_counter() - t0
            assert recvd == len(bulk)
            assert elapsed >= 0.48, f"29.6 Mbps cap failed to pace bulk transfer: {elapsed:.3f}s"
        finally:
            asyncio.run_coroutine_threadsafe(relay.stop(), lim._loop).result(timeout=3.0)
    finally:
        lim.on_shutdown()
        stop_echo.set()
        echo_srv.close()


def test_limiter_tight_burst_and_queue_bound(tmp_path):
    import asyncio
    from modules.bandwidth_limiter import AsyncTokenBucket, _PipeDirection, _RelayServer, rate_to_bytes_per_sec

    bps = rate_to_bytes_per_sec(29.6, "Mbps")
    bucket = AsyncTokenBucket(bps)
    assert bucket.capacity <= 131_072.0
    assert _PipeDirection.HIGH_WATER_QUEUE_BYTES <= 65_536

    echo_srv, echo_port, stop_echo = _start_echo_server()
    ctx = AppContext(tmp_path)
    lim = BandwidthLimiterModule(ctx, {"id": "bandwidth_limiter", "name": "Limiter"})
    try:
        loop = lim._ensure_loop()
        relay = _RelayServer("__global__", "127.0.0.1", echo_port, bps, bps)
        relay_port = asyncio.run_coroutine_threadsafe(relay.start(), loop).result(timeout=3.0)
        try:
            # 1. Fast-sender / slow-reader (175 KB/s) must keep queued/in-flight excess <= 128 KB
            payload_sr = b"S" * 524_288
            max_queued_seen = 0
            with socket.create_connection(("127.0.0.1", relay_port), timeout=10.0) as s:
                def _fast_send():
                    s.sendall(payload_sr)
                    s.shutdown(socket.SHUT_WR)

                th = threading.Thread(target=_fast_send)
                th.start()

                async def _sample_queued() -> int:
                    total_q = 0
                    for sess in list(relay._sessions):
                        total_q += sess.up_pipe.queued_bytes + sess.down_pipe.queued_bytes
                        if sess.client_transport is not None:
                            total_q += sess.client_transport.get_write_buffer_size()
                        if sess.up_transport is not None:
                            total_q += sess.up_transport.get_write_buffer_size()
                    return total_q

                recvd = 0
                while recvd < len(payload_sr):
                    chunk = s.recv(16384)
                    if not chunk:
                        break
                    recvd += len(chunk)
                    q_now = asyncio.run_coroutine_threadsafe(_sample_queued(), loop).result(timeout=1.0)
                    if q_now > max_queued_seen:
                        max_queued_seen = q_now
                    # Pace reader at ~175 KB/s (16 KB / 0.092s)
                    time.sleep(0.092)
                th.join()
            assert recvd == len(payload_sr)
            assert max_queued_seen <= 131_072, f"Queued excess exceeded 128 KB: {max_queued_seen}"

            # 2. Sustained 29.6 Mbps bulk throughput achieves >= 25 Mbps and <= 30 Mbps
            bulk = b"M" * 12_000_000
            t0 = time.perf_counter()
            with socket.create_connection(("127.0.0.1", relay_port), timeout=15.0) as s:
                def _send_bulk():
                    s.sendall(bulk)
                    s.shutdown(socket.SHUT_WR)

                th2 = threading.Thread(target=_send_bulk)
                th2.start()
                recvd_b = 0
                while recvd_b < len(bulk):
                    d = s.recv(65536)
                    if not d:
                        break
                    recvd_b += len(d)
                th2.join()
            dt = time.perf_counter() - t0
            assert recvd_b == len(bulk)
            mbps = (recvd_b * 8.0) / (dt * 1_000_000.0)
            assert 25.0 <= mbps <= 30.0, f"Expected 25-30 Mbps under 29.6 Mbps cap, got {mbps:.2f} Mbps ({dt:.2f}s)"
        finally:
            asyncio.run_coroutine_threadsafe(relay.stop(), loop).result(timeout=3.0)
    finally:
        lim.on_shutdown()
        stop_echo.set()
        echo_srv.close()
