from __future__ import annotations

import json
import unittest

from sbxctl._protocol import (
    decode_frame,
    encode_notification,
    encode_request,
    next_request_id,
    rpc_error_to_exception,
)
from sbxctl.errors import (
    SbxBridgeError,
    SbxConfigError,
    SbxError,
    SbxNotAwakeError,
    SbxNotFoundError,
    SbxTimeoutError,
    SbxUnsupportedError,
)


from sbxctl.types import ResizeResult, SandboxInfo, SandboxResources


class ProtocolTests(unittest.TestCase):
    def test_encode_and_decode(self) -> None:
        rid1 = next_request_id()
        rid2 = next_request_id()
        self.assertGreater(rid2, rid1)

        raw_req = encode_request(rid1, "sandbox.up", {"name": "api"})
        self.assertTrue(raw_req.endswith(b"\n"))
        obj = decode_frame(raw_req)
        self.assertEqual(obj, {"jsonrpc": "2.0", "id": rid1, "method": "sandbox.up", "params": {"name": "api"}})

        raw_notif = encode_notification("cancel", {"id": rid1})
        n_obj = json.loads(raw_notif.decode("utf-8"))
        self.assertNotIn("id", n_obj)
        self.assertEqual(n_obj["method"], "cancel")

    def test_invalid_frame_raises_bridge_error(self) -> None:
        with self.assertRaises(SbxBridgeError):
            decode_frame(b"not-json")
        with self.assertRaises(SbxBridgeError):
            decode_frame(b"[1, 2, 3]")

    def test_error_mapping(self) -> None:
        cases = [
            ({"code": -32001, "message": "no sandbox", "data": {"kind": "not_found"}}, SbxNotFoundError),
            ({"code": -32002, "message": "asleep", "data": {"kind": "not_awake"}}, SbxNotAwakeError),
            ({"code": -32003, "message": "timed out", "data": {"kind": "timeout"}}, SbxTimeoutError),
            ({"code": -32004, "message": "no reserve", "data": {"kind": "unsupported"}}, SbxUnsupportedError),
            ({"code": -32601, "message": "unknown method"}, SbxUnsupportedError),
            ({"code": -32005, "message": "no config", "data": {"kind": "config"}}, SbxConfigError),
            ({"code": -32700, "message": "bad json"}, SbxBridgeError),
            ({"code": -32602, "message": "bad param", "data": {"kind": "invalid_params"}}, SbxError),
            ({"code": -32000, "message": "boom", "data": {"kind": "sbx"}}, SbxError),
        ]
        for err_obj, expected_cls in cases:
            exc = rpc_error_to_exception(err_obj)
            self.assertIsInstance(exc, expected_cls)
            self.assertEqual(str(exc), err_obj["message"])

    def test_resources_and_resize_result_parsing(self) -> None:
        raw_sb = {
            "name": "r1",
            "profile": "dev",
            "status": "awake",
            "kind": "dev",
            "repo": None,
            "branch": None,
            "workdir": "/work",
            "owner": "ada",
            "provider": "modal",
            "createdAt": "2026-01-01T00:00:00Z",
            "wokeAt": "2026-01-01T00:00:01Z",
            "sleptAt": None,
            "resources": {"cpu": 4, "memoryMiB": 8192, "gpu": "A10G", "gpuCount": 1},
        }
        info = SandboxInfo.from_dict(raw_sb)
        self.assertEqual(info.resources, SandboxResources(cpu=4.0, memory_mib=8192, gpu="A10G", gpu_count=1))

        resized = ResizeResult.from_dict({
            "sandbox": {**raw_sb, "resources": {"cpu": 8, "memoryMiB": 16384}},
            "before": {"cpu": 4, "memoryMiB": 8192},
            "resources": {"cpu": 8, "memoryMiB": 16384},
            "changed": True,
            "snapshotId": "snap-123",
            "urls": [{"name": "web", "url": "https://example.com"}],
        })
        self.assertTrue(resized.changed)
        self.assertEqual(resized.before.cpu, 4.0)
        self.assertEqual(resized.resources.memory_mib, 16384)
        self.assertEqual(resized.snapshot_id, "snap-123")
        self.assertEqual(resized.sandbox.resources, SandboxResources(cpu=8.0, memory_mib=16384))
        self.assertEqual(resized.urls[0].url, "https://example.com")

    def test_override_and_resource_param_helpers(self) -> None:
        from sbxctl._client import _apply_override_params, _apply_resource_params

        params: dict[str, object] = {}
        _apply_resource_params(params, cpu=4, memory="16G", gpu="A100:2")
        _apply_override_params(
            params,
            timeout=3600,
            idle_timeout=0,
            workdir="/task",
            block_network=True,
        )
        self.assertEqual(
            params,
            {
                "cpu": 4,
                "memory": "16G",
                "gpu": "A100:2",
                "timeoutSeconds": 3600,
                "idleTimeoutSeconds": 0,
                "workdir": "/task",
                "blockNetwork": True,
            },
        )

        params_str: dict[str, object] = {}
        _apply_override_params(params_str, sandbox_timeout="2h", idle_timeout="15m", egress_allow=["api.example.com"])
        self.assertEqual(
            params_str,
            {"timeout": "2h", "idleTimeout": "15m", "egressAllow": ["api.example.com"]},
        )

        with self.assertRaises(ValueError):
            _apply_override_params({}, timeout=60, sandbox_timeout=120)


if __name__ == "__main__":
    unittest.main()
