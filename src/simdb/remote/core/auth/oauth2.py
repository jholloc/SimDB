from typing import Optional, final

import jwt
import requests
from flask import Request

from ....config import Config
from ._authenticator import Authenticator
from ._exceptions import AuthenticationError
from ._user import User


@final
class OAuth2Authenticator(Authenticator):
    """
    Authenticator for authenticating using an OAuth2 server.

    This requires the following extra parameters in the server configuration:
    oauth2_issuer_url  - the issuer URL for the OAuth2 authentication
    oauth2_client_id   - the client ID for the OAuth2 authentication
    """

    Name = "OAuth2"

    def __init__(self, config: Config):
        super().__init__()
        self.issuer = config.get_option("authentication.oauth2_issuer_url")
        self.audience = config.get_option("authentication.oauth2_client_id")
        # Fetch JWKS from OIDC discovery
        oidc_config = requests.get(
            f"{self.issuer}/.well-known/openid-configuration"
        ).json()
        jwks_uri = oidc_config["jwks_uri"]
        self.jwks = requests.get(jwks_uri).json()

    def authenticate(self, config: Config, request: Request) -> Optional[User]:
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise AuthenticationError("Missing or invalid Authorization header")

        token = auth_header.split(" ")[1]

        try:
            # Decode and verify JWT
            decoded = jwt.decode(
                token,
                self.jwks,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer,
            )
            name = decoded.get("name")
            email = decoded.get("email")
            return User(name, email)
        except jwt.JWTError as err:
            raise AuthenticationError(f"Invalid token: {str(err)}")
