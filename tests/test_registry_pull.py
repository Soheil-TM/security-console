from unittest import TestCase
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

from security_console.registry_pull import repository_pull_token


class RegistryPullTest(TestCase):
    def exchange(self, realm):
        status = MagicMock(status=401)
        status.getheader.return_value = 'Bearer realm="' + realm + '",service="registry",scope="registry:catalog:*"'
        first, second = MagicMock(), MagicMock()
        first.getresponse.return_value.__enter__.return_value = status
        answer = MagicMock(status=200)
        answer.read.return_value = b'{"token":"ephemeral"}'
        second.getresponse.return_value.__enter__.return_value = answer
        with patch("security_console.registry_pull.http.client.HTTPSConnection", side_effect=[first, second]), \
             patch("security_console.registry_pull.ssl.create_default_context"):
            token = repository_pull_token("registry.example:5050/team/app@sha256:" + "1" * 64,
                                          "reader", "scoped-password", "project-ca")
        return token, second

    def test_request_only_repository_pull(self):
        token, conn = self.exchange("https://registry.example:5050/jwt/auth")
        self.assertEqual(token, "ephemeral")
        method, uri = conn.request.call_args.args
        self.assertEqual(method, "GET")
        self.assertEqual(parse_qs(urlsplit(uri).query)["scope"], ["repository:team/app:pull"])

    def test_refuse_untrusted_challenges(self):
        for realm in ["https://other.example:5050/jwt/auth", "http://registry.example:5050/jwt/auth",
                      "https://registry.example/jwt/auth", "https://user@registry.example:5050/jwt/auth"]:
            with self.subTest(realm=realm), self.assertRaises(RuntimeError):
                self.exchange(realm)
