#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
fixture=$(mktemp -d)
java_id=
rust_id=
cleanup() {
    if [ -n "$java_id" ]; then docker rm -f "$java_id" >/dev/null; fi
    if [ -n "$rust_id" ]; then docker rm -f "$rust_id" >/dev/null; fi
    rm -rf "$fixture"
}
trap cleanup EXIT
for purpose in jws detached; do
    openssl rand 32 > "$fixture/$purpose.secret"
    node node/signing-key.js "$purpose" "$fixture/$purpose.secret" "$fixture/$purpose.jwe" > "$fixture/$purpose.json"
done
jws_kid=$(jq -er .kid "$fixture/jws.json")
detached_kid=$(jq -er .kid "$fixture/detached.json")
# Both containers are UID 65532. These keys are disposable CI fixtures.
chmod 755 "$fixture"
chmod 644 "$fixture"/*
export RAHASYA_CRYPTO_V2_ENABLED=true RAHASYA_SIGNING_V2_ENABLED=true
export RAHASYA_CRYPTO_V2_TOKEN=test_encryption_bearer_token_00000000000001
export RAHASYA_SIGNING_V2_TOKEN=test_signing_bearer_token_00000000000000002
export RAHASYA_SIGNING_V2_JWS_KEY_FILE=/keys/jws.jwe RAHASYA_SIGNING_V2_JWS_SECRET_FILE=/keys/jws.secret
export RAHASYA_SIGNING_V2_DETACHED_KEY_FILE=/keys/detached.jwe RAHASYA_SIGNING_V2_DETACHED_SECRET_FILE=/keys/detached.secret
export RAHASYA_SIGNING_V2_JWS_KID="$jws_kid" RAHASYA_SIGNING_V2_DETACHED_KID="$detached_kid"
SPRING_APPLICATION_JSON=$(jq -nc --arg jws "$jws_kid" --arg detached "$detached_kid" '
  {rahasya: {signing: {v2: {
    jws: {kid: $jws, "key-file": "/keys/jws.jwe", "secret-file": "/keys/jws.secret"},
    detached: {kid: $detached, "key-file": "/keys/detached.jwe", "secret-file": "/keys/detached.secret"}
  }}}}')
export SPRING_APPLICATION_JSON
start() {
    docker run --detach --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m \
        --cap-drop ALL --security-opt no-new-privileges --publish 127.0.0.1::8080 \
        --mount "type=bind,src=$fixture,dst=/keys,readonly" \
        -e SPRING_APPLICATION_JSON -e RAHASYA_CRYPTO_V2_ENABLED -e RAHASYA_CRYPTO_V2_TOKEN \
        -e RAHASYA_SIGNING_V2_ENABLED -e RAHASYA_SIGNING_V2_TOKEN \
        -e RAHASYA_SIGNING_V2_JWS_KEY_FILE -e RAHASYA_SIGNING_V2_JWS_SECRET_FILE -e RAHASYA_SIGNING_V2_JWS_KID \
        -e RAHASYA_SIGNING_V2_DETACHED_KEY_FILE -e RAHASYA_SIGNING_V2_DETACHED_SECRET_FILE -e RAHASYA_SIGNING_V2_DETACHED_KID \
        "$1"
}
java_id=$(start "$1")
rust_id=$(start "$2")
for container in "$java_id" "$rust_id"; do
    endpoint=$(docker port "$container" 8080/tcp)
    if ! curl --silent --show-error --fail --retry 30 --retry-all-errors --retry-delay 1 \
        --max-time 3 --retry-max-time 60 "http://$endpoint/actuator/health"; then
        docker logs "$container"
        exit 1
    fi
done
python3 tests/container-contract.py "http://$(docker port "$java_id" 8080/tcp)" "http://$(docker port "$rust_id" 8080/tcp)"
