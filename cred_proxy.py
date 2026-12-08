"""Credential proxy: the model asks for an action by name, the proxy adds the secret.

The model never sees the API key. It sees a handle ("crm") and the result.
Run: python3 cred_proxy.py
"""
import re

SECRETS = {"crm": "sk-live-9f2a7c41d8e3b650"}  # in real life: a vault or env var read by the proxy only
SECRET_PATTERN = re.compile(r"sk-[a-z]+-[0-9a-f]{12,}")


def crm_api(path: str, api_key: str) -> dict:
    """Stand-in for a real HTTP call. It echoes the key in an error, as sloppy APIs do."""
    if path == "/broken":
        return {"status": 500, "body": f"upstream error, request had Authorization: Bearer {api_key}"}
    return {"status": 200, "body": f"customer record for {path}"}


def scrub(text: str) -> str:
    """Remove anything shaped like a secret before the model can read it."""
    return SECRET_PATTERN.sub("[redacted]", text)


def proxy_call(handle: str, path: str) -> dict:
    key = SECRETS[handle]
    result = crm_api(path, key)
    return {"status": result["status"], "body": scrub(result["body"])}


def naive_call(path: str) -> dict:
    """The pattern to avoid: the key sits in the agent's own environment and error text."""
    return crm_api(path, SECRETS["crm"])


if __name__ == "__main__":
    print("naive  :", naive_call("/broken")["body"])
    print("proxied:", proxy_call("crm", "/broken")["body"])
    leaked = SECRET_PATTERN.search(proxy_call("crm", "/broken")["body"])
    print("secret reaches model context:", bool(leaked))
