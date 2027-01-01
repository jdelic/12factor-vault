import datetime
import logging
import os
from typing import Dict, Optional, Tuple, Union, Any, TypeVar, Type

import hvac
from django.apps.config import AppConfig
from django.db.backends.base.base import BaseDatabaseWrapper
from requests.exceptions import RequestException


_log = logging.getLogger(__name__)


class VaultCredentialProviderException(Exception):
    pass


class VaultAuthentication:
    """
    The basic interface expected by `VaultCredentialProvider`. Most implementations will want to go
    with `BaseVaultAuthenticator`.
    """
    def authenticated_client(self, *args: Any, **kwargs: Any) -> hvac.Client:
        """
        :param args: must be passed on to `hvac.Client`
        :param kwargs: must be passed on to `hvac.Client`
        :return: A `hvac.Client` instance which is authenticated with Vault
        """
        raise NotImplementedError("Subclasses of VaultAuthentication must implement authenticated_client")


# TypeVar for the factory methods in BaseVaultAuthenticator
T = TypeVar('T', bound='BaseVaultAuthenticator')


class BaseVaultAuthenticator(VaultAuthentication):
    """
    Use one of the factory methods (`approle`, `token`, `ssl_client_cert`) to create an instance.
    """
    def __init__(self) -> None:
        self.credentials: Optional[Union[str, Tuple[str, Optional[str]]]] = None
        self.authtype: Optional[str] = None
        self.authmount: Optional[str] = None
        self.unwrap_response = False
        super().__init__()

    @classmethod
    def approle(cls: Type[T], role_id: str, secret_id: Optional[str]=None, mountpoint: str="approle") -> T:
        i = cls()
        i.credentials = (role_id, secret_id)
        i.authmount = mountpoint
        i.authtype = "approle"
        return i

    @classmethod
    def ssl_client_cert(cls: Type[T], certfile: str, keyfile: str) -> T:
        if not os.path.isfile(certfile) or not os.access(certfile, os.R_OK):
            raise VaultCredentialProviderException("File not found or not readable: %s" % certfile)

        if not os.path.isfile(keyfile) or not os.access(keyfile, os.R_OK):
            raise VaultCredentialProviderException("File not found or not readable: %s" % keyfile)

        i = cls()
        i.credentials = (certfile, keyfile)
        i.authtype = "ssl"
        return i

    @classmethod
    def token(cls: Type[T], token: str, authtype: str = "token") -> T:
        """
        This method can be used to effect many authentication adapters, like
        token authenticaation and GitHub
        """
        i = cls()
        i.credentials = token
        i.authtype = authtype
        return i

    @classmethod
    def username_and_password(cls: Type[T], username: str, password: str, authtype: str = "ldap") -> T:
        """
        This method can be used for many authentication adapters, like okta, ldap, etc.
        """
        i = cls()
        i.credentials = (username, password)
        i.authtype = authtype
        return i

    @classmethod
    def role_and_jwt(cls: Type[T], role: str, jwt: str, authtype: str = "jwt") -> T:
        """
        This method can be used to effect many authentication adapters, like
        Kubernetes, Azure, GCP, and JWT/OIDC
        """
        i = cls()
        i.credentials = (role, jwt)
        i.authtype = authtype
        return i

    def _mount(self, parameter: str) -> Dict[str, str]:
        """
        :return: Arguments for hvac's login methods. Without a mount point, hvac uses the adapter's default.
        """
        return {parameter: self.authmount} if self.authmount is not None else {}

    def authenticated_client(self, *args: Any, **kwargs: Any) -> hvac.Client:
        if self.authtype == "token":
            kwargs["token"] = self.credentials
            cl = hvac.Client(*args, **kwargs)
        elif self.authtype == "ssl":
            # hvac logs in with the client's certificate
            kwargs["cert"] = self.credentials
            cl = hvac.Client(*args, **kwargs)
            cl.auth.cert.login(**self._mount("mount_point"))
        elif self.authtype is None or self.credentials is None:
            raise VaultCredentialProviderException("No Vault credentials configured")
        else:
            cl = hvac.Client(*args, **kwargs)
            try:
                auth_adapter = getattr(cl.auth, self.authtype)
            except AttributeError:
                raise VaultCredentialProviderException("unknown auth method %s" % self.authtype)

            # hvac's JWT and OIDC adapters name their login method and its mount point parameter differently
            if self.authtype in ("jwt", "oidc"):
                login, mount_parameter = auth_adapter.jwt_login, "path"
            else:
                login, mount_parameter = auth_adapter.login, "mount_point"

            # token() stores a single string
            credentials = (self.credentials,) if isinstance(self.credentials, str) else self.credentials
            login(*credentials, **self._mount(mount_parameter))

        if not cl.is_authenticated():
            raise VaultCredentialProviderException("Unable to authenticate Vault client using provided credentials "
                                                   "(type=%s)" % self.authtype)
        return cl


class VaultAuth12Factor(BaseVaultAuthenticator):
    """
    This class configures a Vault client instance from environment variables. The environment variables supported are:

    ============================  =========================  ==================================
    Environment Variable          Vault auth backend         Direct configuration static method
    ============================  =========================  ==================================
    VAULT_TOKEN                   Token authentication       token(str)
    VAULT_ROLEID, VAULT_SECRETID  Approle authentication     approle(str, str, str, bool)
    VAULT_SSLCERT, VAULT_SSLKEY   SSL Client authentication  ssl_client_cert(str, str)
    ============================  =========================  ==================================

    It can also be configured directly by calling one of the direct configuration methods.
    """
    def __init__(self) -> None:
        super().__init__()

    @staticmethod
    def has_envconfig() -> bool:
        """
        (static)
        :return: True if enough information is available in the environment to authenticate to Vault
        """
        if (os.getenv("VAULT_TOKEN", None) or
                (os.getenv("VAULT_SSLCERT", None) and os.getenv("VAULT_SSLKEY", None)) or
                (os.getenv("VAULT_ROLEID", None) and os.getenv("VAULT_SECRETID", None))):
            return True

        return False

    @staticmethod
    def fromenv() -> 'VaultAuth12Factor':
        """
        :return: Load configuration from the environment and return a configured instance
        """
        token = os.getenv("VAULT_TOKEN")
        role_id, secret_id = os.getenv("VAULT_ROLEID"), os.getenv("VAULT_SECRETID")
        certfile, keyfile = os.getenv("VAULT_SSLCERT"), os.getenv("VAULT_SSLKEY")

        if token:
            i = VaultAuth12Factor.token(token)
        elif role_id and secret_id:
            i = VaultAuth12Factor.approle(role_id, secret_id)
        elif certfile and keyfile:
            i = VaultAuth12Factor.ssl_client_cert(certfile, keyfile)
        else:
            raise VaultCredentialProviderException("Unable to configure Vault authentication from the environment")

        e = os.getenv("VAULT_UNWRAP", "False")
        if e.lower() in ["true", "1", "yes"]:
            i.unwrap_response = True
        return i


class VaultCredentialProvider:
    """
    The `VaultCredentialProvider` uses credentials from a `VaultAuthentication` implementation to connect to
    Vault and read credentials from `secretpath`. It then provides `username` and `password` as properties while
    managing the lease and renewing the credentials as needed.

    This class also optionally enforces connection security through `pin_cacert`.

    You can use this in a Django `settings.DATABASES` `dict` like this:

    .. code-block:: python

        VAULT = VaultAuth12Factor.fromenv()
        CREDS = VaultCredentialProvider("https://vault.local:8200/", VAULT,
                                        os.getenv("VAULT_DATABASE_PATH", "db-mydatabase/creds/fullaccess"),
                                        os.getenv("VAULT_CA", None), True,
                                        DEBUG)

        DATABASES = {
            'default': DjangoAutoRefreshDBCredentialsDict(CREDS, {
                'ENGINE': 'django.db.backends.postgresql',
                'NAME': os.getenv("DATABASE_NAME", "mydatabase"),
                'USER': CREDS.username,
                'PASSWORD': CREDS.password,
                'HOST': '127.0.0.1',
                'PORT': '5432',
                'SET_ROLE': os.getenv("DATABASE_PARENTROLE", "mydatabaseowner")  # requires django-postgresql-setrole
            }),
        }
    """
    def __init__(self, vaulturl: str, vaultauth: VaultAuthentication, secretpath: str, pin_cacert: Optional[str]=None,
                 ssl_verify: bool=False, debug_output: bool=False) -> None:
        self.vaulturl = vaulturl
        self._vaultauth = vaultauth
        self.secretpath = secretpath
        self.pin_cacert = pin_cacert
        self.ssl_verify = ssl_verify
        self.debug_output = debug_output
        self._cache: Optional[Dict[str, str]] = None
        self._leasetime: Optional[datetime.datetime] = None
        self._updatetime: Optional[datetime.datetime] = None
        self._lease_id: Optional[str] = None

    def _now(self) -> datetime.datetime:
        return datetime.datetime.now()

    def _refresh(self) -> Dict[str, str]:
        vcl = self._vaultauth.authenticated_client(
            url=self.vaulturl,
            verify=self.pin_cacert if self.pin_cacert else self.ssl_verify
        )

        try:
            result = vcl.read(self.secretpath)
        except RequestException as e:
            raise VaultCredentialProviderException(
                "Unable to read credentials from path '%s' with request error: %s" %
                (self.secretpath, str(e))
            ) from e

        if result is None:
            raise VaultCredentialProviderException("Vault has no credentials at path '%s'" % self.secretpath)

        credentials = result.get("data") if isinstance(result, dict) else None
        if (not isinstance(result, dict) or not isinstance(credentials, dict) or "username" not in credentials or
                "password" not in credentials):
            if self.debug_output:
                _log.debug("Unexpected answer from Vault path %s: %s", self.secretpath, result)
            # the answer can contain secrets, so the exception only names its fields
            fields = ", ".join(sorted(credentials)) if isinstance(credentials, dict) else "no data"
            raise VaultCredentialProviderException(
                "Answer from Vault path %s did not match expected structure (data->{username, password}). It has: %s" %
                (self.secretpath, fields)
            )

        self._cache = credentials
        self._lease_id = result["lease_id"]
        self._leasetime = self._now()
        self._updatetime = self._leasetime + datetime.timedelta(seconds=int(result["lease_duration"]))

        _log.debug("Loaded new Vault DB credentials from %s:\nlease_id=%s\nleasetime=%s\nduration=%s\n"
                   "username=%s\npassword=%s",
                   self.secretpath,
                   self._lease_id, str(self._leasetime), result["lease_duration"], credentials["username"],
                   credentials["password"] if self.debug_output else "Password withheld, debug output is disabled")

        return credentials

    def _current_credentials(self) -> Dict[str, str]:
        # Returns the whole dict, so that callers get values from the same lease and never see an empty cache.
        if self._cache is None or self._updatetime is None or (self._updatetime - self._now()).total_seconds() < 10:
            # if we have less than 10 seconds in a lease ot no lease at all, we get new credentials
            _log.info("Vault DB credential lease has expired, refreshing %s" % self.secretpath)
            credentials = self._refresh()
            _log.info("refresh done (%s, %s)" % (self._lease_id, str(self._updatetime)))
            return credentials

        return self._cache

    def _get_or_update(self, key: str) -> str:
        return self._current_credentials()[key]

    @property
    def username(self) -> str:
        return self._get_or_update("username")

    @property
    def password(self) -> str:
        return self._get_or_update("password")

    @property
    def credentials(self) -> Tuple[str, str]:
        """
        :return: ``(username, password)`` from the same lease, so a refresh can't happen between reading them
        """
        credentials = self._current_credentials()
        return credentials["username"], credentials["password"]


class DjangoAutoRefreshDBCredentialsDict(Dict[str, Any]):
    def __init__(self, provider: VaultCredentialProvider, *args: Any, **kwargs: Any) -> None:
        self._provider = provider
        super().__init__(*args, **kwargs)

    def _current_credential(self, key: str) -> str:
        # Always ask the provider, which only contacts Vault when the lease is about to expire or already has. This way
        # a new database connection uses valid credentials right away, instead of first failing with expired ones and
        # relying on django-dbconn-retry's pre_reconnect hook to refresh them for the retry.
        self.refresh_credentials()
        return super().__getitem__(key)

    def __getitem__(self, key: str) -> Any:
        if key in ("USER", "PASSWORD"):
            return self._current_credential(key)
        return super().__getitem__(key)

    def get(self, key: Any, default: Any = None) -> Any:
        if key in ("USER", "PASSWORD"):
            return self._current_credential(key)
        return super().get(key, default)

    def refresh_credentials(self) -> None:
        self["USER"], self["PASSWORD"] = self._provider.credentials

    def __str__(self) -> str:
        return "DjangoAutoRefreshDBCredentialsDict(%s)" % super().__str__()

    def __repr__(self) -> str:
        return "DjangoAutoRefreshDBCredentialsDict(%s)" % super().__repr__()


def refresh_credentials_hook(sender: type, *, dbwrapper: BaseDatabaseWrapper, **kwargs: Any) -> None:
    # settings_dict will be the dictionary from the database connection
    # so this supports multiple databases in settings.py
    if isinstance(dbwrapper.settings_dict, DjangoAutoRefreshDBCredentialsDict):
        dbwrapper.settings_dict.refresh_credentials()


class DjangoIntegration(AppConfig):
    name = "vault12factor"

    def ready(self) -> None:
        from django_dbconn_retry import pre_reconnect
        pre_reconnect.connect(refresh_credentials_hook)
