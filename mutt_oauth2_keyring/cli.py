#!/usr/bin/env python3
#
#   Copyright (C) 2020 Alexander Perlis - Original version
#   Copyright (C) 2024 Benjamin Collet
#
#   This program is free software; you can redistribute it and/or
#   modify it under the terms of the GNU General Public License as
#   published by the Free Software Foundation; either version 2 of the
#   License, or (at your option) any later version.
#
#   This program is distributed in the hope that it will be useful,
#   but WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
#   General Public License for more details.
#
#   You should have received a copy of the GNU General Public License
#   along with this program; if not, write to the Free Software
#   Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
#   02110-1301, USA.
"""Mutt OAuth2 token management with Keyring support"""

import argparse
import base64
import hashlib
import http.server
import io
import json
import logging
import secrets
import socket
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

import keyring
import qrcode
from pydantic import ValidationError

from mutt_oauth2_keyring.config import AuthFlow, Settings

logging.basicConfig(
    format="%(levelname)s: %(message)s",
    level=logging.WARNING,
)
logger = logging.getLogger("mutt-oauth2-keyring")

try:
    config = Settings()
except ValidationError as e:
    for error in e.errors():
        logger.error(
            f"Configuration error: {error['msg']}: "
            f"{'.'.join(str(node) for node in error['loc'])}"
        )
    sys.exit(1)


def fetch_token(registration):
    token = {}
    tk = keyring.get_password("mutt-oauth2", registration.name)
    if tk is not None:
        try:
            token = json.loads(tk)
        except json.decoder.JSONDecodeError:
            logger.error("Could not parse token, clearing")
            keyring.set_password("mutt-oauth2", registration.name, json.dumps({}))
    logger.debug(f"Obtained from keystore: {json.dumps(token)}")
    return token


def save_token(registration, token):
    keyring.set_password("mutt-oauth2", registration.name, json.dumps(token))


def clear_token(registration):
    try:
        keyring.delete_password("mutt-oauth2", registration.name)
        logger.info(f"Token for registration{registration.name} cleared")
    except keyring.errors.PasswordDeleteError as e:
        logger.error(e)


def access_token_valid(token):
    """Returns True when stored access token exists and is still valid at this
    time."""
    token_exp = token["access_token_expiration"]
    return token_exp and datetime.now() < datetime.fromisoformat(token_exp)


def update_tokens(registration, r):
    """Takes a response dictionary, extracts tokens out of it, and updates
    token file."""
    token = fetch_token(registration)
    token["access_token"] = r["access_token"]
    token["access_token_expiration"] = (
        datetime.now() + timedelta(seconds=int(r["expires_in"]))
    ).isoformat()
    if "refresh_token" in r:
        token["refresh_token"] = r["refresh_token"]
    save_token(registration, token)
    logger.info(
        f"Obtained new access token, expires {token['access_token_expiration']}"
    )
    return token


def access(registration):
    token = fetch_token(registration)

    if not token:
        logger.error("No token found, please authenticate first.")
        sys.exit(1)

    if not access_token_valid(token):
        logger.info(
            "Invalid or expired access token; using refresh token "
            "to obtain new access token."
        )
        if not token["refresh_token"]:
            logger.error("No refresh token available, please re-authenticate.")
            sys.exit(1)

        p = {"client_id": registration.client_id}
        p.update(
            {
                "client_secret": registration.client_secret,
                "refresh_token": token["refresh_token"],
                "grant_type": "refresh_token",
            }
        )
        try:
            response = urllib.request.urlopen(
                registration.token_endpoint, urllib.parse.urlencode(p).encode()
            )
        except urllib.error.HTTPError as err:
            print(err.code, err.reason)
            response = err

        response = response.read()
        logger.debug(response)
        response = json.loads(response)

        if "error" in response:
            logger.error(response["error"])
            if "error_description" in response:
                logger.error(response["error_description"])
            logger.error("Refresh token failure, please re-authenticate.")
            sys.exit(1)
        token = update_tokens(registration, response)

    if not access_token_valid(token):
        logger.error("No valid access token. This should not be able to happen.")
        sys.exit(1)

    logger.info(f"Access Token: {token['access_token']}")
    print(token["access_token"])


def auth(registration):
    token = fetch_token(registration)

    if not token:
        token["email"] = registration.email
        token["access_token"] = ""
        token["access_token_expiration"] = ""
        token["refresh_token"] = ""
        save_token(registration, token)

    p = {"client_id": registration.client_id}

    # Microsoft uses 'tenant'
    if registration.tenant is not None:
        p["tenant"] = registration.tenant

    p["scope"] = " ".join(registration.scopes)

    if registration.auth_flow == AuthFlow.AUTHCODE:
        if registration.authorization_endpoint is None:
            logger.error("Missing authorization_endpoint in issuer response")
            sys.exit(1)

        verifier = secrets.token_urlsafe(90)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()
        )[:-1]
        redirect_uri = registration.redirect_uri
        listen_port = 0

        if registration.redirect_uri is None:
            # Find an available port to listen on
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            listen_port = s.getsockname()[1]
            s.close()
            redirect_uri = "http://localhost:" + str(listen_port) + "/"

        p.update(
            {
                "login_hint": token["email"],
                "response_type": "code",
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )

        url = list(urllib.parse.urlparse(registration.authorization_endpoint))
        query = dict(urllib.parse.parse_qsl(url[4]))
        query.update(p)
        url[4] = urllib.parse.urlencode(query, quote_via=urllib.parse.quote)

        print(urllib.parse.urlunparse(url))

        authcode = ""
        if registration.redirect_uri is not None:
            authcode = input(
                "Visit displayed URL to retrieve authorization code. Enter "
                "code from server (might be in browser address bar): "
            )
        else:
            print(
                "Visit displayed URL to authorize this application. Waiting...",
                end="",
                flush=True,
            )

            class MyHandler(http.server.BaseHTTPRequestHandler):
                """Handles the browser query resulting from redirect to redirect_uri."""

                # pylint: disable=C0103
                def do_HEAD(self):
                    """Response to a HEAD requests."""
                    self.send_response(200)
                    self.send_header("Content-type", "text/html")
                    self.end_headers()

                def do_GET(self):
                    """For GET request, extract code parameter from URL."""
                    # pylint: disable=W0603
                    nonlocal authcode
                    querystring = urllib.parse.urlparse(self.path).query
                    querydict = urllib.parse.parse_qs(querystring)
                    if "code" in querydict:
                        authcode = querydict["code"][0]
                    self.do_HEAD()
                    self.wfile.write(
                        b"<html><head><title>Authorizaton result</title></head>"
                    )
                    self.wfile.write(
                        b"<body><p>Authorization redirect completed. You may "
                        b"close this window.</p></body></html>"
                    )

                def log_message(*arg):
                    pass

            with http.server.HTTPServer(("127.0.0.1", listen_port), MyHandler) as httpd:
                try:
                    while not authcode:
                        httpd.handle_request()
                except KeyboardInterrupt:
                    pass

        print()

        if not authcode:
            sys.exit("Did not obtain an authcode.")

        for k in (
            "response_type",
            "login_hint",
            "code_challenge",
            "code_challenge_method",
        ):
            del p[k]

        p.update(
            {
                "grant_type": "authorization_code",
                "code": authcode,
                "client_secret": registration.client_secret,
                "code_verifier": verifier,
            }
        )

        try:
            response = urllib.request.urlopen(
                registration.token_endpoint, urllib.parse.urlencode(p).encode()
            )
        except urllib.error.HTTPError as err:
            print(err.code, err.reason)
            response = err

        response = response.read()
        logger.debug(response)
        response = json.loads(response)

        if "error" in response:
            logger.error(response["error"])

            if "error_description" in response:
                logger.error(response["error_description"])
            sys.exit(1)

    elif registration.auth_flow == AuthFlow.DEVICECODE:
        if registration.device_authorization_endpoint is None:
            logger.error("Missing device_authorization_endpoint")
            sys.exit(1)

        try:
            response = urllib.request.urlopen(
                registration.device_authorization_endpoint,
                urllib.parse.urlencode(p).encode(),
            )
        except urllib.error.HTTPError as err:
            print(err.code, err.reason)
            response = err

        response = response.read()
        logger.debug(response)
        response = json.loads(response)

        if "error" in response:
            logger.error(response["error"])

            if "error_description" in response:
                logger.error(response["error_description"])
            sys.exit(1)

        qr = qrcode.QRCode()
        qr.add_data(response["verification_uri_complete"])
        f = io.StringIO()
        qr.print_ascii(out=f)
        f.seek(0)

        print(
            f"""
Please visit the following URL to authorize this application:
    {response["verification_uri_complete"]}
{f.read()}
"""
        )

        p.update(
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_secret": registration.client_secret,
                "device_code": response["device_code"],
            }
        )

        interval = int(response["interval"])

        print("Polling...", end="", flush=True)
        while True:
            try:
                time.sleep(interval)
                print(".", end="", flush=True)

                try:
                    response = urllib.request.urlopen(
                        registration.token_endpoint, urllib.parse.urlencode(p).encode()
                    )
                except urllib.error.HTTPError as err:
                    # Not actually always an error, might just mean "keep trying..."
                    response = err

                response = response.read()
                logger.debug(response)
                response = json.loads(response)

                if "error" not in response:
                    break
                if response["error"] == "authorization_declined":
                    print(" user declined authorization.")
                    sys.exit(1)
                if response["error"] == "expired_token":
                    print(" too much time has elapsed.")
                    sys.exit(1)
                if response["error"] != "authorization_pending":
                    print(response["error"])
                    if "error_description" in response:
                        print(response["error_description"])
                    sys.exit(1)

            except KeyboardInterrupt:
                print()
                logger.warning("User cancelled request")
                sys.exit(1)
        print()

    else:
        logger.error(f'Unknown OAuth2 flow "{registration.auth_flow}.')
        sys.exit(1)

    update_tokens(registration, response)


def main():
    ap = argparse.ArgumentParser(
        epilog="""
    This script obtains and prints a valid OAuth2 access token.
    State is maintained in the system keyring.
    """
    )
    ap.add_argument("-v", "--verbose", action="store_true", help="increase verbosity")
    ap.add_argument("-d", "--debug", action="store_true", help="enable debug output")
    ap.add_argument(
        "-r",
        "--registration",
        type=str,
        choices=[registration.name for registration in config.registrations],
        required=True,
        help="registration provider",
    )
    subparsers = ap.add_subparsers(
        help="Action to perform", dest="action", required=True
    )
    subparsers.add_parser("auth", help="Run the authorisation flow")
    subparsers.add_parser("access", help="Retrieve or refresh an access token")
    subparsers.add_parser("clear", help="Clear stored token")
    args = ap.parse_args()

    if args.debug:
        logger.setLevel(logging.DEBUG)
    elif args.verbose:
        logger.setLevel(logging.INFO)

    registration = next(
        (
            registration
            for registration in config.registrations
            if registration.name == args.registration
        ),
        None,
    )

    if registration.issuer_endpoint is not None:
        try:
            response = urllib.request.urlopen(registration.issuer_endpoint)
        except urllib.error.HTTPError as err:
            logger.warning(f"Error fetching issuer_endpoint: {err.code} {err.reason}")
            response = err

        response = response.read()
        logger.debug(response)

        try:
            issuer = json.loads(response)
        except json.decoder.JSONDecodeError:
            logger.error("Error decoding issuer_endpoint JSON payload")
            sys.exit(1)

        if "error" in issuer:
            logger.error(issuer["error"])

            if "error_description" in issuer:
                logger.error(issuer["error_description"])
            sys.exit(1)

        for endpoint in (
            "authorization_endpoint",
            "device_authorization_endpoint",
            "token_endpoint",
        ):
            if getattr(registration, endpoint) is None:
                setattr(registration, endpoint, issuer.get(endpoint, None))

        if registration.token_endpoint is None:
            logger.error("Missing token_endpoint in issuer response")
            sys.exit(1)

    if args.action == "auth":
        auth(registration)
    elif args.action == "access":
        access(registration)
    elif args.action == "clear":
        clear_token(registration)


if __name__ == "__main__":
    main()
