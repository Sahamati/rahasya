"""Exercise the shared Java and Rust v2 HTTP contract in both directions."""
from datetime import datetime
import json
import sys
import urllib.error
import urllib.request

ENCRYPT_TOKEN = "test_encryption_bearer_token_00000000000001"
SIGN_TOKEN = "test_signing_bearer_token_00000000000000002"
SUITE = "rahasya-hpke-mlkem1024-hkdf-sha512-aes256gcm-pilot-2"
PAYLOAD = "aW50ZXJvcA"
CONTEXT = {"audience": "interop", "transaction": "container-test", "purpose": "test"}


def call(base, route, body=None, *, status=200, token=ENCRYPT_TOKEN):
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"{base}/crypto/v2/{route}",
        data=json.dumps(body).encode() if body is not None else None,
        headers=headers,
    )
    try:
        response = urllib.request.urlopen(request, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        assert response.status == status, (route, response.status, status)
        assert response.headers.get("Cache-Control") == "no-store", route
        if status >= 400:
            if status == 401:
                assert response.headers.get("WWW-Authenticate") == "Bearer"
            return None
        return json.load(response)


def encryption(sender, receiver):
    result = call(receiver, "capabilities")
    assert result["suites"] == [SUITE]
    assert result["maxPayloadBytes"] == 1024 * 1024
    call(receiver, "capabilities", status=401, token="invalid")
    descriptor = call(receiver, "keys", {"suite": SUITE, "audience": "interop"}, status=201)
    imported = {key: descriptor[key] for key in ("suite", "audience", "publicKey", "expiresAt")}
    registered = call(sender, "keys", imported, status=201)
    assert datetime.fromisoformat(registered.pop("expiresAt")) == datetime.fromisoformat(
        descriptor["expiresAt"]
    )
    assert registered == {key: value for key, value in descriptor.items() if key != "expiresAt"}
    assert call(receiver, "keys/" + descriptor["kid"]) == descriptor
    body = {"context": CONTEXT, "plaintext": PAYLOAD, "kid": descriptor["kid"]}
    envelope = call(sender, "encrypt", body)
    assert envelope["enc"] != call(sender, "encrypt", body)["enc"]
    assert call(receiver, "decrypt", {"expectedContext": CONTEXT, "envelope": envelope}) == {
        "plaintext": PAYLOAD
    }
    wrong_context = dict(CONTEXT, purpose="wrong-purpose")
    call(receiver, "decrypt", {"expectedContext": wrong_context, "envelope": envelope}, status=400)
    call(sender, "encrypt", dict(body, context=dict(CONTEXT, additional=True)), status=400)


def signing(sender, receiver):
    call(sender, "signing/jwks", status=401)
    keys = call(sender, "signing/jwks", token=SIGN_TOKEN)["keys"]
    assert keys == call(receiver, "signing/jwks", token=SIGN_TOKEN)["keys"]
    assert len(keys) == 2 and keys[0]["kid"] != keys[1]["kid"]
    jws = call(sender, "jws/sign", {"payload": PAYLOAD}, token=SIGN_TOKEN)
    assert call(receiver, "jws/verify", jws, token=SIGN_TOKEN) == {"valid": True}
    signature = call(sender, "detached/sign", {"payload": PAYLOAD}, token=SIGN_TOKEN)
    verify = {"payload": PAYLOAD, "signature": signature}
    assert call(receiver, "detached/verify", verify, token=SIGN_TOKEN) == {"valid": True}
    assert call(receiver, "detached/verify", dict(verify, payload=""), token=SIGN_TOKEN) == {
        "valid": False
    }


if __name__ == "__main__":
    first, second = sys.argv[1:]
    for origin, destination in ((first, second), (second, first)):
        encryption(origin, destination)
        signing(origin, destination)
    print("HTTP encryption and signing contracts passed in both directions.")
