import os
from typing import Any, Dict, List, Tuple
from unittest.mock import patch

import hvac
import hvac.exceptions
import requests
from django.conf import settings
from django.db import connection
from django.test import SimpleTestCase
from django_dbconn_retry import pre_reconnect
from hvac.adapters import JSONAdapter

from vault12factor import BaseVaultAuthenticator, VaultAuth12Factor, VaultAuthentication, \
    VaultCredentialProvider, VaultCredentialProviderException


class VaultDatabaseConnectionTests(SimpleTestCase):
    databases = {"default"}

    def setUp(self) -> None:
        # start every test with a new database connection, like every request does with CONN_MAX_AGE=0
        connection.close()

    def whoami(self) -> Dict[str, Any]:
        response = self.client.get("/whoami/")
        self.assertEqual(response.status_code, 200)
        return response.json()

    def role_exists(self, rolename: str) -> bool:
        with connection.cursor() as cursor:
            cursor.execute("SELECT count(*) FROM pg_roles WHERE rolname = %s", (rolename,))
            return cursor.fetchone()[0] == 1

    def test_connects_with_vault_credentials(self) -> None:
        result = self.whoami()
        self.assertTrue(result["session_user"].startswith("v-approle-"), result["session_user"])
        self.assertEqual(result["session_user"], settings.CREDS.username)
        # django-postgresql-setrole switched to the role that owns the database
        self.assertEqual(result["current_user"], "vaulttest")

    def test_reconnects_with_new_credentials_after_lease_expired(self) -> None:
        old_user = self.whoami()["session_user"]
        connection.close()

        # Simulate the lease running out: Vault revokes it, which drops the PostgreSQL user, and the provider's
        # cached lease is marked as expired.
        root = hvac.Client(url=settings.VAULT_ADDRESS, token=os.environ["VAULT_ROOT_TOKEN"])
        root.sys.revoke_lease(settings.CREDS._lease_id)
        settings.CREDS._updatetime = settings.CREDS._now()

        new_user = self.whoami()["session_user"]
        self.assertNotEqual(new_user, old_user)
        self.assertEqual(new_user, settings.CREDS.username)
        self.assertFalse(self.role_exists(old_user))

    def test_connects_without_retry_after_lease_expired(self) -> None:
        old_user = self.whoami()["session_user"]
        connection.close()

        root = hvac.Client(url=settings.VAULT_ADDRESS, token=os.environ["VAULT_ROOT_TOKEN"])
        root.sys.revoke_lease(settings.CREDS._lease_id)
        settings.CREDS._updatetime = settings.CREDS._now()

        # django-dbconn-retry only sends pre_reconnect after a connection attempt failed
        failed_attempts = []

        def count_failed_attempts(sender: type, **kwargs: Any) -> None:
            failed_attempts.append(sender)

        pre_reconnect.connect(count_failed_attempts)
        try:
            new_user = self.whoami()["session_user"]
        finally:
            pre_reconnect.disconnect(count_failed_attempts)

        self.assertNotEqual(new_user, old_user)
        self.assertEqual(failed_attempts, [])


class AuthAdapterTests(SimpleTestCase):
    """
    Checks the login requests that hvac sends to Vault, without a Vault server.
    """
    def login_request(self, auth: BaseVaultAuthenticator) -> Tuple[str, Any]:
        requests: List[Tuple[str, Any]] = []

        class RecordingAdapter(JSONAdapter):
            def request(self, method: str, url: str, *args: Any, **kwargs: Any) -> Dict[str, Any]:
                requests.append((url, kwargs.get("json")))
                return {"auth": {"client_token": "vault-token"}}

        client = auth.authenticated_client(adapter=RecordingAdapter)
        self.assertEqual(client.token, "vault-token")
        return requests[0]

    def test_logs_in_at_the_default_mount_point(self) -> None:
        for auth, url, body in [
            (BaseVaultAuthenticator.token("ghp_123456", authtype="github"),
             "/v1/auth/github/login", {"token": "ghp_123456"}),
            (BaseVaultAuthenticator.username_and_password("alice", "secret"),
             "/v1/auth/ldap/login/alice", {"password": "secret"}),
            (BaseVaultAuthenticator.username_and_password("alice", "secret", authtype="userpass"),
             "/v1/auth/userpass/login/alice", {"password": "secret"}),
            (BaseVaultAuthenticator.role_and_jwt("web", "ey.x.y"),
             "/v1/auth/jwt/login", {"role": "web", "jwt": "ey.x.y"}),
            (BaseVaultAuthenticator.role_and_jwt("web", "ey.x.y", authtype="oidc"),
             "/v1/auth/oidc/login", {"role": "web", "jwt": "ey.x.y"}),
            (BaseVaultAuthenticator.role_and_jwt("web", "ey.x.y", authtype="kubernetes"),
             "/v1/auth/kubernetes/login", {"role": "web", "jwt": "ey.x.y"}),
            (BaseVaultAuthenticator.ssl_client_cert(__file__, __file__), "/v1/auth/cert/login", {}),
            (BaseVaultAuthenticator.approle("role", "secret"),
             "/v1/auth/approle/login", {"role_id": "role", "secret_id": "secret"}),
        ]:
            with self.subTest(authtype=auth.authtype):
                self.assertEqual(self.login_request(auth), (url, body))

    def test_logs_in_at_a_custom_mount_point(self) -> None:
        for auth, url in [
            (BaseVaultAuthenticator.token("ghp_123456", authtype="github"), "/v1/auth/custom/login"),
            (BaseVaultAuthenticator.username_and_password("alice", "secret"), "/v1/auth/custom/login/alice"),
            (BaseVaultAuthenticator.role_and_jwt("web", "ey.x.y"), "/v1/auth/custom/login"),
            (BaseVaultAuthenticator.ssl_client_cert(__file__, __file__), "/v1/auth/custom/login"),
        ]:
            with self.subTest(authtype=auth.authtype):
                auth.authmount = "custom"
                self.assertEqual(self.login_request(auth)[0], url)

        auth = BaseVaultAuthenticator.approle("role", "secret", mountpoint="custom")
        self.assertEqual(self.login_request(auth)[0], "/v1/auth/custom/login")

    def test_rejects_missing_credentials(self) -> None:
        with self.assertRaisesMessage(VaultCredentialProviderException, "No Vault credentials configured"):
            BaseVaultAuthenticator().authenticated_client()

    def test_reads_credentials_from_the_environment(self) -> None:
        approle = {"VAULT_ROLEID": "role", "VAULT_SECRETID": "secret"}
        cert = {"VAULT_SSLCERT": __file__, "VAULT_SSLKEY": __file__}
        for env, authtype, credentials in [
            ({"VAULT_TOKEN": "token", **approle, **cert}, "token", "token"),
            ({**approle, **cert}, "approle", ("role", "secret")),
            ({"VAULT_ROLEID": "role", **cert}, "ssl", (__file__, __file__)),
        ]:
            with self.subTest(authtype=authtype), patch.dict(os.environ, env, clear=True):
                auth = VaultAuth12Factor.fromenv()
                self.assertEqual((auth.authtype, auth.credentials), (authtype, credentials))
                self.assertFalse(auth.unwrap_response)

        with patch.dict(os.environ, {"VAULT_TOKEN": "token", "VAULT_UNWRAP": "true"}, clear=True):
            self.assertTrue(VaultAuth12Factor.fromenv().unwrap_response)
        with patch.dict(os.environ, {"VAULT_ROLEID": "role"}, clear=True):
            self.assertRaises(VaultCredentialProviderException, VaultAuth12Factor.fromenv)


class VaultCredentialProviderTests(SimpleTestCase):
    def provider(self, answer: Any, debug_output: bool = False) -> VaultCredentialProvider:
        class AnsweringAdapter(JSONAdapter):
            def request(self, *args: Any, **kwargs: Any) -> Any:
                if isinstance(answer, Exception):
                    raise answer
                return answer

        class Auth(VaultAuthentication):
            def authenticated_client(self, *args: Any, **kwargs: Any) -> hvac.Client:
                return hvac.Client(token="token", adapter=AnsweringAdapter)

        return VaultCredentialProvider("http://vault", Auth(), "db/creds/typo", debug_output=debug_output)

    def test_reports_unusable_answers(self) -> None:
        for answer, message in [
            (hvac.exceptions.InvalidPath(), "Vault has no credentials at path 'db/creds/typo'"),
            ({"data": {"username": "alice", "pass": "x"}}, "It has: pass, username"),
            ({"data": None}, "It has: no data"),
            ({}, "It has: no data"),
            (requests.Response(), "It has: no data"),
        ]:
            with self.subTest(answer=answer), self.assertRaisesMessage(VaultCredentialProviderException, message):
                self.provider(answer).username

    def test_only_debug_output_contains_unexpected_answers(self) -> None:
        # what the key-value store (version 2) returns
        answer = {"data": {"data": {"username": "alice", "password": "hunter2"}, "metadata": {"version": 1}}}
        for debug_output in [False, True]:
            with self.subTest(debug_output=debug_output), self.assertLogs("vault12factor", "DEBUG") as logs:
                with self.assertRaises(VaultCredentialProviderException) as raised:
                    self.provider(answer, debug_output).username
                self.assertIn("It has: data, metadata", str(raised.exception))
                self.assertNotIn("hunter2", str(raised.exception))
                self.assertEqual(debug_output, "hunter2" in "".join(logs.output))
