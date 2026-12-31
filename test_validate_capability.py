import copy
import unittest

from validate_capability import validate_capability, validate_request

DOC = {
    "protocol_version": 1,
    "agent_label": "tehran-1",
    "arch": "linux-amd64",
    "cores": [
        {"core": "ctunnel", "core_version": "2.0.0",
         "methods": [{"method_id": 1, "method": "6to4"}],
         "flags": {"needs_privilege": True, "privilege_available": True,
                   "needs_port": True, "can_enable": True}},
        {"core": "udp2raw", "core_version": "20230206.0",
         "methods": [{"method_id": 1, "method": "faketcp"}],
         "flags": {"needs_privilege": True, "privilege_available": False,
                   "needs_port": True, "can_enable": False}},
    ],
}


class ValidateCapability(unittest.TestCase):
    def test_valid_document(self):
        self.assertEqual(validate_capability(DOC), [])

    def test_version_rejected(self):
        bad = copy.deepcopy(DOC)
        bad["protocol_version"] = 99
        self.assertTrue(any("protocol_version_unsupported" in e
                            for e in validate_capability(bad)))

    def test_compatible_request(self):
        request = {"core": "ctunnel", "method_id": 1, "method": "6to4"}
        self.assertEqual(validate_request(DOC, request), [])

    def test_can_enable_false_rejected(self):
        request = {"core": "udp2raw", "method_id": 1, "method": "faketcp"}
        errors = validate_request(DOC, request)
        self.assertTrue(any("can_enable_false" in e for e in errors))
        self.assertTrue(any("privilege_unavailable" in e for e in errors))

    def test_unknown_method_rejected(self):
        request = {"core": "ctunnel", "method_id": 2, "method": "nope"}
        self.assertTrue(any("method_unknown" in e
                            for e in validate_request(DOC, request)))


if __name__ == "__main__":
    unittest.main()
