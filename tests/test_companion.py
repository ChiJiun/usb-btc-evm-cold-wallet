"""Online Companion tests: PUBLIC compromised BIP39 vector only; no real funds/RPC."""
import copy
import hashlib
import http.client
import json
import threading
from urllib.parse import urlsplit

import pytest
from eth_account import Account

from usb_cold_wallet.companion_core import (
    CompanionSession, JsonRpc, canonical, pack_envelope, parse_watch_only, decode_json,
    checked_address, CHAIN_ID,
)
from usb_cold_wallet.companion_web import create_server
from usb_cold_wallet.keys import root_from_mnemonic, watch_only, evm_account
from usb_cold_wallet.evm import decode_signed_eip1559, sign_evm
from usb_cold_wallet.exchange import package as strict_exchange_package, verify as strict_exchange_verify

PUBLIC_TEST_MNEMONIC = "abandon " * 11 + "about"  # publicly known and unusable for real funds
TEST_ROOT = root_from_mnemonic(PUBLIC_TEST_MNEMONIC)
PUBLIC = watch_only(TEST_ROOT, count=2)
ADDRESS = PUBLIC["evm"]["address"]
TO = "0x000000000000000000000000000000000000dEaD"


class FakeRpc:
    display_endpoint = "https://mock-sepolia.test"

    def __init__(self):
        self.balance = 5 * 10**18
        self.nonce = 7
        self.chain_ok = True
        self.receipt = None
        self.found = True
        self.timeout_on_send = False
        self.fake_hash = False
        self.sent = []

    def assert_sepolia(self):
        if not self.chain_ok:
            raise ValueError("RPC chain mismatch")

    def account_state(self, address):
        self.assert_sepolia()
        assert address == ADDRESS
        return self.balance, self.nonce

    def fee_quote(self):
        return 2_000_000_000, 1_000_000_000

    def call(self, method, params):
        self.assert_sepolia()
        if method == "eth_getTransactionCount":
            return hex(self.nonce)
        if method == "eth_sendRawTransaction":
            self.sent.append(params[0])
            if self.timeout_on_send:
                raise ValueError("network timeout")
            return "0x" + "0" * 64 if self.fake_hash else "0x" + __import__("eth_utils").keccak(hexstr=params[0]).hex()
        if method == "eth_getTransactionReceipt":
            return self.receipt
        if method == "eth_getTransactionByHash":
            return {"hash": params[0]} if self.found else None
        raise AssertionError(f"Unexpected RPC {method}")


def session_with_wallet():
    rpc = FakeRpc()
    app = CompanionSession(rpc)
    app.import_wallet(canonical(PUBLIC))
    return app, rpc


def sign_result(tx=None, account=None):
    if tx is None:
        raise AssertionError("Supply the requested transaction")
    account = account or evm_account(TEST_ROOT)
    signed = Account.sign_transaction(tx, account.key)
    raw = "0x" + signed.raw_transaction.hex()
    decoded = decode_signed_eip1559(raw)
    return {
        "chain_id": CHAIN_ID,
        "from": account.address,
        "to": tx["to"],
        "value_wei": tx["value"],
        "max_fee_wei": tx["gas"] * tx["maxFeePerGas"],
        "max_total_wei": tx["value"] + tx["gas"] * tx["maxFeePerGas"],
        "decoded_transaction": decoded,
        "transaction_hash": decoded["transaction_hash"],
        "signed_raw_transaction": raw,
    }


def prepare_session():
    app, rpc = session_with_wallet()
    req = app.prepare(TO, "0.01")
    return app, rpc, req


def test_imports_bare_and_issue5_exchange_watch_only():
    assert parse_watch_only(canonical(PUBLIC))["evm"]["address"] == ADDRESS
    exported = pack_envelope("watch-only", PUBLIC)
    assert parse_watch_only(canonical(exported))["bitcoin"]["account_tpub"].startswith("tpub")
    tx = {"type": 2, "chainId": CHAIN_ID, "nonce": 0, "to": TO,
          "value": 1000, "gas": 21000, "maxFeePerGas": 2000000000,
          "maxPriorityFeePerGas": 1000000000, "data": "0x"}
    assert pack_envelope("evm-request", tx)["network"] == "sepolia"
    with pytest.raises(ValueError, match="EVM request"):
        pack_envelope("evm-request", {"chainId": CHAIN_ID})


def test_watch_only_rejects_secret_malformed_btc_wrong_network_and_duplicate():
    with pytest.raises(ValueError, match="Duplicate"):
        parse_watch_only(b'{"bitcoin":1,"bitcoin":2,"evm":3}')
    compromised = copy.deepcopy(PUBLIC)
    compromised["evm"]["seed"] = "never import secrets"
    with pytest.raises(ValueError, match="Secret"):
        parse_watch_only(canonical(compromised))
    compromised = copy.deepcopy(PUBLIC)
    compromised["bitcoin"]["receive_addresses"][0] = compromised["bitcoin"]["receive_addresses"][1]
    with pytest.raises(ValueError, match="do not match"):
        parse_watch_only(canonical(compromised))
    compromised = copy.deepcopy(PUBLIC)
    compromised["evm"]["chain_id"] = 1
    with pytest.raises(ValueError, match="Unsupported"):
        parse_watch_only(canonical(compromised))
    enveloped = pack_envelope("watch-only", copy.deepcopy(PUBLIC))
    enveloped["payload"]["evm"]["address"] = TO
    with pytest.raises(ValueError, match="integrity"):
        parse_watch_only(canonical(enveloped))
    with pytest.raises(ValueError):
        decode_json(b"x" * 210000)


@pytest.mark.parametrize("addr", ["0x1", "0xZ" + "0" * 39, "0x000000000000000000000000000000000000dEAD"])
def test_rejects_invalid_ethereum_address(addr):
    with pytest.raises(ValueError):
        checked_address(addr)


def test_prepare_review_session_binding_and_replay_control():
    app, rpc, req = prepare_session()
    tx = req["pending"]["tx"]
    assert tx["nonce"] == 7
    assert tx["chainId"] == CHAIN_ID
    assert tx["gas"] == 21000
    assert tx["maxFeePerGas"] == 2_000_000_000
    assert req["pending"]["digest"] == hashlib.sha256(canonical(tx)).hexdigest()
    assert req["envelope"] == app.request_envelope()
    assert req["envelope"]["payload"] == tx
    assert app.overview()["balance_wei"] == str(rpc.balance)
    assert app.public_view()["btc_addresses"] == PUBLIC["bitcoin"]["receive_addresses"]
    with pytest.raises(ValueError, match="previous request"):
        app.prepare(TO, "0.02")
    with pytest.raises(ValueError, match="Cancel"):
        app.import_wallet(canonical(PUBLIC))
    app.cancel()
    with pytest.raises(ValueError, match="No pending"):
        app.request_envelope()
    assert app.prepare(TO, "0.01")["pending"]["request_id"] != req["pending"]["request_id"]


@pytest.mark.parametrize("amount,fee", [
    ("0", ""), ("-0.5", ""), ("0.0000000000000000001", ""), ("1e3", ""),
    ("0.1", "1001"), ("0.1", "0.1"), ("0.1", "5e2")
])
def test_rejects_invalid_amount_and_fees(amount, fee):
    app, _ = session_with_wallet()
    with pytest.raises(ValueError):
        app.prepare(TO, amount, fee)


def test_insufficient_balance_and_wrong_rpc_chain():
    app, rpc = session_with_wallet()
    rpc.balance = 1
    with pytest.raises(ValueError, match="Insufficient"):
        app.prepare(TO, "0.01")
    rpc.balance = 5 * 10**18
    rpc.chain_ok = False
    with pytest.raises(ValueError, match="chain"):
        app.prepare(TO, "0.01")


def test_accept_signed_raw_transaction_verify_broadcast_and_status():
    app, rpc, req = prepare_session()
    signed = sign_result(req["pending"]["tx"])
    response = pack_envelope("evm-signed", signed)
    verified = app.accept_signed(canonical(response))
    assert verified["stage"] == "verified"
    assert verified["tx_hash"] == "0x" + signed["transaction_hash"].removeprefix("0x")
    assert "signed" not in json.dumps(verified)
    with pytest.raises(ValueError, match="No unsigned"):
        app.accept_signed(canonical(response))
    submitted = app.broadcast()
    assert submitted["stage"] == "broadcasted" and len(rpc.sent) == 1
    with pytest.raises(ValueError, match="cannot repeat"):
        app.broadcast()
    assert app.check_status()["result"] == "pending"
    rpc.receipt = {"transactionHash": submitted["tx_hash"], "blockNumber": "0x20", "status": "0x1"}
    assert app.check_status()["result"] == "confirmed"
    rpc.receipt["status"] = "0x0"
    assert app.check_status()["result"] == "reverted"


@pytest.mark.parametrize("mutation", [
    lambda tx: tx.update(to="0x0000000000000000000000000000000000000001"),
    lambda tx: tx.update(chainId=1),
    lambda tx: tx.update(nonce=tx["nonce"]+1),
    lambda tx: tx.update(value=tx["value"]+1),
    lambda tx: tx.update(maxFeePerGas=tx["maxFeePerGas"]+1),
    lambda tx: tx.update(maxPriorityFeePerGas=tx["maxPriorityFeePerGas"]+1),
    lambda tx: tx.update(gas=22000),
    lambda tx: tx.update(data="0x1234"),
])
def test_signed_raw_payload_changes_are_rejected(mutation):
    app, rpc, req = prepare_session()
    tx = dict(req["pending"]["tx"])
    mutation(tx)
    raw = sign_result(tx)
    with pytest.raises(ValueError, match="differs"):
        app.accept_signed(canonical(raw))
    assert app.pending["stage"] == "prepared"
    assert not rpc.sent


def test_other_signer_tampered_metadata_wrong_hash_and_replay():
    app, _, req = prepare_session()
    tx = req["pending"]["tx"]
    different = Account.from_key(bytes.fromhex("11"*32))
    with pytest.raises(ValueError, match="differs"):
        app.accept_signed(canonical(sign_result(tx, different)))
    signed = sign_result(tx)
    signed["transaction_hash"] = "0x" + "f"*64
    with pytest.raises(ValueError, match="mismatch"):
        app.accept_signed(canonical(signed))
    signed = sign_result(tx)
    signed["from"] = TO
    with pytest.raises(ValueError, match="mismatch"):
        app.accept_signed(canonical(signed))
    signed = sign_result(tx)
    signed["value_wei"] += 1
    with pytest.raises(ValueError, match="mismatch"):
        app.accept_signed(canonical(signed))
    # Old signed transaction cannot match a newly prepared request.
    original = sign_result(tx)
    app.cancel()
    app.prepare(TO, "0.02")
    with pytest.raises(ValueError, match="differs"):
        app.accept_signed(canonical(original))


def test_rpc_receipt_disappearance_warns_of_possible_reorg():
    app, rpc, req = prepare_session()
    app.accept_signed(canonical(sign_result(req["pending"]["tx"])))
    result = app.broadcast()
    rpc.receipt = {
        "transactionHash": result["tx_hash"], "status": "0x1",
        "blockNumber": "0x20", "blockHash": "0x" + "1" * 64,
    }
    assert app.check_status()["result"] == "confirmed"
    rpc.receipt = None
    assert app.check_status()["result"] == "reorg_suspected"
    assert app.check_status()["reorg_warning"] is True
    rpc.receipt = {
        "transactionHash": result["tx_hash"], "status": "0x1",
        "blockNumber": "0x21", "blockHash": "0x" + "2" * 64,
    }
    assert app.check_status()["result"] == "confirmed"
    assert app.check_status()["reorg_warning"]


def test_rejects_invalid_signed_raw_and_envelope():
    app, rpc, req = prepare_session()
    signed = sign_result(req["pending"]["tx"])
    broken = dict(signed, signed_raw_transaction="0xabc")
    with pytest.raises(ValueError):
        app.accept_signed(canonical(broken))
    broken = pack_envelope("evm-signed", signed)
    broken["network"] = "ethereum-mainnet"
    with pytest.raises(ValueError, match="network"):
        app.accept_signed(canonical(broken))
    assert not rpc.sent


def test_stale_nonce_blocked_before_broadcast_and_rpc_timeout_no_auto_retry():
    app, rpc, req = prepare_session()
    app.accept_signed(canonical(sign_result(req["pending"]["tx"])))
    rpc.nonce += 1
    with pytest.raises(ValueError, match="Stale nonce"):
        app.broadcast()
    assert not rpc.sent and app.pending["stage"] == "verified"
    rpc.nonce -= 1
    rpc.timeout_on_send = True
    with pytest.raises(ValueError, match="unknown"):
        app.broadcast()
    assert app.pending["stage"] == "broadcast_unknown"
    assert len(rpc.sent) == 1
    with pytest.raises(ValueError, match="cannot repeat"):
        app.broadcast()
    rpc.found = False
    assert app.check_status()["result"] == "not_found"


def test_rpc_wrong_hash_not_auto_rebroadcast():
    app, rpc, req = prepare_session()
    app.accept_signed(canonical(sign_result(req["pending"]["tx"])))
    rpc.fake_hash = True
    with pytest.raises(ValueError, match="different transaction hash"):
        app.broadcast()
    assert len(rpc.sent) == 1 and app.pending["stage"] == "broadcast_unknown"


def test_rpc_url_validation_and_no_credential_echo():
    for url in ["http://evil.example", "ftp://localhost", "https://user:pass@foo.test",
                "http://localhost#secret", "not-a-url"]:
        with pytest.raises(ValueError):
            JsonRpc(url)
    assert JsonRpc("https://example.org/path?token=not-logged").display_endpoint == "https://example.org"
    assert JsonRpc("http://127.0.0.1:8545").display_endpoint == "http://127.0.0.1:8545"


def test_json_rpc_strict_id_response_size_and_explicit_errors(monkeypatch):
    from io import BytesIO
    import usb_cold_wallet.companion_core as core

    class Response:
        def __init__(self, raw):
            self.data = BytesIO(raw)
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, n): return self.data.read(n)

    values = []
    def urlopen(request, timeout):
        payload = json.loads(request.data)
        response = values.pop(0)
        response["id"] = payload["id"] if response.get("id") == "same" else response.get("id")
        return Response(canonical(response))
    monkeypatch.setattr(core, "urlopen", urlopen)
    client = JsonRpc("https://localhost:8545")
    values.extend([{"jsonrpc": "2.0", "id": "same", "result": CHAIN_ID and hex(CHAIN_ID)}])
    client.assert_sepolia()
    values.extend([{"jsonrpc": "2.0", "id": "same", "result": "0x1"}])
    with pytest.raises(ValueError, match="chain mismatch"):
        client.assert_sepolia()
    values.extend([{"jsonrpc": "2.0", "id": 0, "result": "0xaa36a7"}])
    with pytest.raises(ValueError, match="ID mismatch"):
        client.assert_sepolia()


def test_rpc_and_local_http_reject_nonfinite_json_numbers(monkeypatch):
    from io import BytesIO
    import usb_cold_wallet.companion_core as core

    class Reply:
        def __init__(self, payload):
            self.reader = BytesIO(payload)
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return None
        def read(self, length):
            return self.reader.read(length)

    def poisoned_rpc(request, timeout):
        request_id = json.loads(request.data)["id"]
        return Reply(('{"jsonrpc":"2.0","id":' + str(request_id) +
                      ',"result":{"balance":NaN}}').encode("ascii"))

    monkeypatch.setattr(core, "urlopen", poisoned_rpc)
    with pytest.raises(ValueError, match="Non-finite"):
        JsonRpc("https://example.org").call("eth_getBalance", [])

    server, app, token = create_server(FakeRpc(), 0)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        port = server.server_port
        for literal in (b'{"raw":NaN}', b'{"raw":Infinity}', b'{"raw":-Infinity}'):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
            conn.request("POST", "/api/import", body=literal, headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": f"http://127.0.0.1:{port}",
                "X-Companion-Token": token,
                "Content-Type": "application/json",
            })
            result = conn.getresponse()
            assert result.status == 400
            assert b"Non-finite" in result.read()
            conn.close()
        assert app.wallet is None
    finally:
        server.shutdown()
        server.server_close()
        worker.join(5)


def test_loopback_http_rejects_cross_origin_and_serves_ui_without_remote_resources():
    rpc=FakeRpc()
    server, app, token = create_server(rpc, 0)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    port=server.server_port

    def call(method, path, body=None, *, host=None, origin=None, token_value=None):
        connection=http.client.HTTPConnection("127.0.0.1",port,timeout=4)
        headers={"Host":host or f"127.0.0.1:{port}"}
        if token_value is not None:
            headers["X-Companion-Token"]=token_value
        if origin is not None:
            headers["Origin"]=origin
        if body is not None:
            headers["Content-Type"]="application/json"
        connection.request(method,path,body=None if body is None else canonical(body),headers=headers)
        response=connection.getresponse()
        status=response.status
        raw=response.read()
        headers_out=dict(response.getheaders())
        connection.close()
        return status,raw,headers_out

    try:
        code, html,_=call("GET","/")
        assert code==200 and b"Watch-only Companion" in html and token.encode() in html
        code, js, headers=call("GET","/companion.js")
        assert code==200 and b"private key" not in js.lower()
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        code,_,_=call("POST","/api/import",{"raw":canonical(PUBLIC).decode()},token_value=token)
        assert code==403
        code,_,_=call("POST","/api/import",{"raw":canonical(PUBLIC).decode()},
                      origin="https://evil.example",token_value=token)
        assert code==403
        code,_,_=call("POST","/api/import",{"raw":canonical(PUBLIC).decode()},
                      host="evil.example",origin=f"http://127.0.0.1:{port}",token_value=token)
        assert code==403
        code,body,_=call("POST","/api/import",{"raw":canonical(PUBLIC).decode()},
                         origin=f"http://127.0.0.1:{port}",token_value=token)
        assert code==200 and json.loads(body)["loaded"]
        code,body,_=call("POST","/api/prepare",
                         {"recipient":TO,"amount_eth":"0.01","max_fee_gwei":""},
                         origin=f"http://127.0.0.1:{port}",token_value=token)
        assert code==200 and json.loads(body)["pending"]["stage"]=="prepared"
        code,body,_=call("GET","/api/request",token_value=token)
        assert code==200 and json.loads(body)["kind"]=="evm-request"
        signed=sign_result(app.pending["tx"])
        code,body,_=call("POST","/api/accept",{"raw":canonical(signed).decode()},
                         origin=f"http://127.0.0.1:{port}",token_value=token)
        assert code==200 and json.loads(body)["stage"]=="verified"
        code,body,_=call("POST","/api/broadcast",{},
                         origin=f"http://127.0.0.1:{port}",token_value=token)
        assert code==200 and json.loads(body)["stage"]=="broadcasted"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def test_main_exchange_evm_request_and_signed_result_are_end_to_end_compatible():
    """Actual #11 schema must be identical on both sides of the air gap."""
    app, rpc, _ = prepare_session()
    request = app.request_envelope()
    raw = app.request_raw_json()
    assert decode_json(raw) == request
    assert request == strict_exchange_package("evm-request", app.pending["tx"])
    unsigned = strict_exchange_verify(request, "evm-request")
    signed = sign_evm(TEST_ROOT, unsigned, TO, unsigned["value"])
    envelope = strict_exchange_package("evm-signed", signed)
    assert strict_exchange_verify(envelope, "evm-signed") == signed
    assert app.accept_signed(canonical(envelope))["stage"] == "verified"
    assert app.broadcast()["stage"] == "broadcasted"
    assert len(rpc.sent) == 1



def test_companion_usb_cli_policy_sign_broadcast_end_to_end(tmp_path, monkeypatch):
    """Companion -> strict USB -> offline CLI anchored policy -> raw EVM compare -> broadcast."""
    import hashlib
    from usb_cold_wallet import cli
    from usb_cold_wallet.exchange import write as write_exchange
    from usb_cold_wallet.policy import default_profile, save_profile
    from usb_cold_wallet.vault import encrypt_mnemonic, save_vault

    password = "public-test-vector-signing-password"
    app, rpc, _ = prepare_session()
    vault = tmp_path / "test.vault"
    save_vault(vault, encrypt_mnemonic(PUBLIC_TEST_MNEMONIC, password))
    policy = vault.with_name(vault.name + ".policy")
    save_profile(policy, default_profile(TEST_ROOT), TEST_ROOT, password)
    anchor = hashlib.sha256(policy.read_bytes()).hexdigest()
    incoming, outgoing = tmp_path / "unsigned.json", tmp_path / "signed.json"
    write_exchange(incoming, "evm-request", app.pending["tx"])
    monkeypatch.setattr(cli.getpass, "getpass",
                        lambda prompt: password if prompt.startswith(("Vault", "Policy")) else "")
    monkeypatch.setattr("builtins.input",
                        lambda prompt: prompt.split("type '", 1)[1].split("'", 1)[0])
    assert cli.main([
        "--vault", str(vault), "sign-evm", "--request", str(incoming),
        "--to", TO, "--wei", str(app.pending["tx"]["value"]),
        "--expected-policy-sha256", anchor, "--out", str(outgoing),
    ]) == 0
    signed = strict_exchange_verify(decode_json(outgoing.read_bytes()), "evm-signed")
    assert signed["from"] == ADDRESS
    assert app.accept_signed(outgoing.read_bytes())["stage"] == "verified"
    assert app.broadcast()["stage"] == "broadcasted"
    assert rpc.sent == [signed["signed_raw_transaction"]]


def test_companion_qr_policy_sign_broadcast_end_to_end():
    """Companion -> QR session -> anchored-policy decision -> signed response -> broadcast check."""
    from usb_cold_wallet.policy import default_profile
    from usb_cold_wallet.qr_workflow import (
        prepare_evm_qr, sign_offline, verify_evm_response,
    )
    app, rpc, _ = prepare_session()
    tx = app.pending["tx"]
    request = prepare_evm_qr(tx, ADDRESS, TO, tx["value"])
    response = sign_offline(
        TEST_ROOT, request, recipient=TO, amount=tx["value"],
        profile=default_profile(TEST_ROOT), extra_confirmation="UNVERIFIED RECIPIENT",
    )
    assert verify_evm_response(request, response)["transaction_hash"] == response["payload"]["transaction_hash"]
    signed = strict_exchange_package("evm-signed", response["payload"])
    other, other_rpc = session_with_wallet()
    other.prepare(TO, "0.02")
    with pytest.raises(ValueError):
        other.accept_signed(canonical(signed))
    assert other_rpc.sent == []  # Reject an unrelated pending request before broadcast.
    assert app.accept_signed(canonical(signed))["stage"] == "verified"
    assert app.broadcast()["stage"] == "broadcasted"
    assert len(rpc.sent) == 1


def test_companion_gui_policy_sign_broadcast_end_to_end():
    """Companion -> shared GUI ReviewSession -> policy -> strict signed-v1 -> broadcast."""
    from usb_cold_wallet.policy import default_profile
    from usb_cold_wallet.review import build_review_plan, ReviewSession
    app, rpc, _ = prepare_session()
    plan = build_review_plan(app.request_envelope(), TEST_ROOT, "evm-request")
    session = ReviewSession(plan)
    for i in range(len(plan.pages)):
        session.acknowledge(i, plan.review_digest)
    session.set_confirmation(plan.challenge, plan.review_digest)
    signed = session.sign(TEST_ROOT, default_profile(TEST_ROOT),
                          extra_confirmation="UNVERIFIED RECIPIENT")
    assert "request_sha256" not in signed["payload"]
    assert strict_exchange_verify(signed, "evm-signed") == signed["payload"]
    assert app.accept_signed(canonical(signed))["stage"] == "verified"
    assert app.broadcast()["stage"] == "broadcasted"
    assert len(rpc.sent) == 1


def test_main_exchange_watch_only_is_accepted_by_companion():
    envelope = strict_exchange_package("watch-only", PUBLIC)
    assert parse_watch_only(canonical(envelope))["bitcoin"]["master_fingerprint"] == PUBLIC["bitcoin"]["master_fingerprint"]


def test_real_offline_evm_signer_exchange_is_accepted_without_schema_loss():
    app, rpc, _ = prepare_session()
    tx = app.pending["tx"]
    signed = sign_evm(TEST_ROOT, tx, TO, tx["value"])
    assert set(signed) == set(sign_result(tx))
    assert app.accept_signed(canonical(pack_envelope("evm-signed", signed)))["stage"] == "verified"
    assert app.broadcast()["stage"] == "broadcasted"
    assert len(rpc.sent) == 1


def test_lossless_http_evm_download_preserves_wei_and_sha256():
    rpc = FakeRpc()
    rpc.balance = 10 ** 21
    server, app, token = create_server(rpc, 0)
    app.import_wallet(canonical(PUBLIC))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        # 18-digit value used to lose precision in JavaScript Number.
        amount = "0.123456789123456789"
        prepared = app.prepare(TO, amount)
        original = app.request_envelope()
        port = server.server_port
        def download(endpoint):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", endpoint, headers={
                "Host": f"127.0.0.1:{port}", "X-Companion-Token": token
            })
            result = conn.getresponse()
            status, payload = result.status, result.read()
            conn.close()
            assert status == 200
            return payload

        raw = download("/api/request-raw")
        envelope = decode_json(raw)
        assert envelope == original
        assert envelope["sha256"] == hashlib.sha256(canonical({
            key: envelope[key] for key in ("format", "version", "kind", "network", "payload")
        })).hexdigest()
        assert envelope["payload"]["value"] == 123456789123456789
        legacy = decode_json(download("/api/request-legacy"))
        assert legacy == original["payload"]
        # The browser display path is now a decimal string, never a lossy Number.
        result = download("/api/wallet")
        pending = json.loads(result)["pending"]
        assert pending["tx"]["value"] == "123456789123456789"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(5)


def restarted_session():
    """A new process after rebooting: same wallet file, no in-memory request."""
    return session_with_wallet()


def test_restart_resumes_exported_request_then_verifies_and_broadcasts():
    before, _, _ = prepare_session()
    exported, original = before.request_raw_json(), before.pending
    signed = canonical(pack_envelope("evm-signed", sign_result(original["tx"])))

    after, rpc = restarted_session()
    with pytest.raises(ValueError, match="No unsigned request"):
        after.accept_signed(signed)
    resumed = after.resume(exported)
    assert resumed["stage"] == "prepared" and resumed["tx_hash"] is None
    assert resumed["tx"] == original["tx"] and resumed["digest"] == original["digest"]
    assert after.request_raw_json() == exported
    with pytest.raises(ValueError, match="verified signature"):
        after.broadcast()
    assert rpc.sent == []
    assert after.accept_signed(signed)["stage"] == "verified"
    assert after.broadcast()["stage"] == "broadcasted" and len(rpc.sent) == 1


def test_resume_never_widens_what_a_signature_must_match():
    before, _, _ = prepare_session()
    tx = before.pending["tx"]
    signed = canonical(sign_result(tx))
    # A consistent but altered request file still cannot adopt the signature.
    for change in ({"value": tx["value"] + 1}, {"nonce": tx["nonce"] + 1}, {"to": ADDRESS}):
        after, _ = restarted_session()
        after.resume(canonical(pack_envelope("evm-request", {**tx, **change})))
        with pytest.raises(ValueError, match="differs"):
            after.accept_signed(signed)
    # Once the nonce has been used, the resumed old transaction cannot be sent.
    after, rpc = restarted_session()
    after.resume(before.request_raw_json())
    after.accept_signed(signed)
    rpc.nonce += 1
    with pytest.raises(ValueError, match="Stale nonce"):
        after.broadcast()
    assert rpc.sent == []


def test_resume_rejects_untrusted_files_and_wrong_session_state():
    before, _, _ = prepare_session()
    exported = before.request_raw_json()
    with pytest.raises(ValueError, match="current request"):
        before.resume(exported)
    with pytest.raises(ValueError, match="watch-only"):
        CompanionSession(FakeRpc()).resume(exported)
    envelope, tx = decode_json(exported), before.pending["tx"]
    tampered = copy.deepcopy(envelope)
    tampered["payload"]["value"] += 1
    bad = [
        canonical(tampered), before.request_raw_json(legacy=True), b"[]", b"not json", exported[:-20],
        canonical(pack_envelope("evm-signed", sign_result(tx))),
        canonical(pack_envelope("watch-only", PUBLIC)),
        canonical(pack_envelope("evm-request", {**tx, "accessList": []})),
        canonical(pack_envelope("evm-request", {**tx, "data": ""})),
    ]
    after, _ = restarted_session()
    for raw in bad:
        with pytest.raises(ValueError):
            after.resume(raw)
        assert after.pending is None


def test_http_resume_keeps_large_wei_as_decimal_string():
    before, rpc = session_with_wallet()
    rpc.balance = 10 ** 21
    before.prepare(TO, "0.123456789123456789")
    server, app, token = create_server(FakeRpc(), 0)
    app.import_wallet(canonical(PUBLIC))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        port = server.server_port

        def post(path, body, origin):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", path, body=b"" if body is None else canonical(body), headers={
                "Host": f"127.0.0.1:{port}", "X-Companion-Token": token,
                "Origin": origin, "Content-Type": "application/json"})
            response = conn.getresponse()
            result = response.status, json.loads(response.read())
            conn.close()
            return result

        local = f"http://127.0.0.1:{port}"
        body = {"raw": before.request_raw_json().decode()}
        # No body: the refusal leaves it unread, which can reset the socket on Windows.
        assert post("/api/resume", None, "https://evil.example")[0] == 403
        assert post("/api/resume", {**body, "extra": 1}, local)[0] == 400
        assert app.pending is None
        status, result = post("/api/resume", body, local)
        assert status == 200 and result["tx"]["value"] == "123456789123456789"
        assert post("/api/resume", body, local)[0] == 400
    finally:
        server.shutdown()
        server.server_close()
        worker.join(5)


@pytest.mark.parametrize("error", [http.client.IncompleteRead(b"{"), http.client.BadStatusLine("x"),
                                   http.client.LineTooLong("header line")])
def test_broken_http_replies_are_ordinary_rejections(monkeypatch, error):
    import usb_cold_wallet.companion_core as core
    from usb_cold_wallet.companion_btc import TestnetEsplora as Esplora

    def broken(*_args, **_kwargs):
        raise error
    monkeypatch.setattr(core, "urlopen", broken)
    with pytest.raises(ValueError, match="RPC unavailable"):
        JsonRpc("https://localhost:8545").assert_sepolia()
    api = Esplora()
    monkeypatch.setattr(api._opener, "open", broken)
    with pytest.raises(ValueError, match="Esplora unavailable"):
        api.fee_rate()


def test_deeply_nested_http_body_gets_an_error_reply():
    server, _app, token = create_server(FakeRpc(), 0)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        port = server.server_port
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/api/cancel", body=b"[" * 60_000, headers={
            "Host": f"127.0.0.1:{port}", "X-Companion-Token": token,
            "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"})
        response = conn.getresponse()
        assert response.status == 400 and "nested" in json.loads(response.read())["error"]
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
