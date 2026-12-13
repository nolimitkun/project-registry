"""Keycloak groups for projects (resources.py), through the admin REST API as the
registry's own client (client credentials; its service account has realm-management's
query-groups, query-users, view-users and manage-users roles: group membership is part of a user).

The registry only touches groups it made: each carries the attribute
project-registry-project = <project>, and a group of that name without it (a realm
group, a hand-made one) is refused, never adopted.
"""
from __future__ import annotations

import time
import urllib.parse

import requests

MARK = "project-registry-project"


class Refused(Exception):
    pass


class Keycloak:
    def __init__(self, url: str, realm: str, client_id: str, client_secret: str, host: str | None = None,
                 session=None):
        self.url, self.realm, self.client_id, self.client_secret = url.rstrip("/"), realm, client_id, client_secret
        self.headers = {"Host": host} if host else {}
        self.http = session or requests.Session()
        self._token, self._expires = None, 0.0

    def token(self) -> str:
        if self._token is None or time.time() > self._expires - 30:
            r = self.http.post(f"{self.url}/realms/{self.realm}/protocol/openid-connect/token", headers=self.headers,
                               data={"grant_type": "client_credentials", "client_id": self.client_id,
                                     "client_secret": self.client_secret}, timeout=15)
            r.raise_for_status()
            body = r.json()
            self._token, self._expires = body["access_token"], time.time() + int(body.get("expires_in") or 60)
        return self._token

    def call(self, method: str, path: str, json=None, params=None, ok=(200, 201, 204)):
        r = self.http.request(method, f"{self.url}/admin/realms/{self.realm}{path}", json=json, params=params,
                              headers={**self.headers, "Authorization": f"Bearer {self.token()}"}, timeout=15)
        if r.status_code not in ok:
            r.raise_for_status()
            raise Refused(f"{method} {path}: {r.status_code}")
        return r

    # --- groups ---
    def group(self, name: str) -> dict | None:
        """The top-level group of that name, with its attributes, or None."""
        r = self.call("GET", "/groups", params={"search": name, "exact": "true", "briefRepresentation": "false"})
        return next((g for g in r.json() if g.get("name") == name), None)

    def ensure_group(self, name: str, project: str) -> str:
        g = self.group(name)
        if g is None:
            r = self.call("POST", "/groups", json={"name": name, "attributes": {MARK: [project]}}, ok=(201, 409))
            g = self.group(name)
            if g is None:
                raise Refused(f"group {name}: not found after creating it ({r.status_code})")
        if (g.get("attributes") or {}).get(MARK) != [project]:
            raise Refused(f"group {name} exists and isn't the registry's (no {MARK}={project}): left alone")
        return g["id"]

    def members(self, gid: str) -> dict[str, str]:
        """user name -> user id."""
        out, first = {}, 0
        while True:
            page = self.call("GET", f"/groups/{gid}/members", params={"first": first, "max": 500,
                                                                       "briefRepresentation": "true"}).json()
            out.update({u["username"]: u["id"] for u in page})
            if len(page) < 500:
                return out
            first += 500

    def user_id(self, username: str) -> str | None:
        r = self.call("GET", "/users", params={"username": username, "exact": "true", "briefRepresentation": "true"})
        return next((u["id"] for u in r.json() if u.get("username") == username), None)

    def add(self, uid: str, gid: str) -> None:
        self.call("PUT", f"/users/{uid}/groups/{gid}")

    def remove(self, uid: str, gid: str) -> None:
        self.call("DELETE", f"/users/{uid}/groups/{gid}", ok=(204, 404))

    def delete_group(self, name: str, project: str) -> bool:
        g = self.group(name)
        if g is None:
            return False
        if (g.get("attributes") or {}).get(MARK) != [project]:
            raise Refused(f"group {name} isn't the registry's: not deleted")
        self.call("DELETE", f"/groups/{urllib.parse.quote(g['id'])}", ok=(204, 404))
        return True
