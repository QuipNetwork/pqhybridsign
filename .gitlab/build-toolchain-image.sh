#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Builds .gitlab/ci-toolchain.Dockerfile with kaniko and pushes it as
# $CI_REGISTRY_IMAGE/ci-toolchain:$TOOLCHAIN_TAG. Runs in the kaniko -debug
# image, so it is POSIX sh with busybox tools only.
#
# The tag is write-once. TOOLCHAIN_TAG must be the first 16 hex digits of
# the Dockerfile's SHA-256, and a tag that already exists in the registry is
# never pushed again, so every job that names a tag always gets the same
# image.
set -eu

dockerfile="$CI_PROJECT_DIR/.gitlab/ci-toolchain.Dockerfile"
image="$CI_REGISTRY_IMAGE/ci-toolchain"

want=$(sha256sum "$dockerfile" | cut -c1-16)
if [ "$want" != "$TOOLCHAIN_TAG" ]; then
    echo "TOOLCHAIN_TAG is $TOOLCHAIN_TAG, but the Dockerfile hashes to $want." >&2
    echo "Set TOOLCHAIN_TAG: \"$want\" in .gitlab-ci.yml." >&2
    exit 1
fi

# The existence check is anonymous, because the project and its registry are
# public. busybox wget does not validate TLS certificates, so no credential
# is sent over it. A wrong answer can only cause a rebuild or a skipped one.
repo=${image#"$CI_REGISTRY"/}
auth=$(wget -q -O- "$CI_SERVER_URL/jwt/auth?service=container_registry&scope=repository:$repo:pull")
token=$(echo "$auth" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
if [ -z "$token" ]; then
    echo "Could not get an anonymous registry token for $repo." >&2
    exit 1
fi
if probe=$(wget -S --spider \
    --header "Authorization: Bearer $token" \
    --header "Accept: application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json,application/vnd.docker.distribution.manifest.list.v2+json" \
    "https://$CI_REGISTRY/v2/$repo/manifests/$TOOLCHAIN_TAG" 2>&1); then
    echo "$image:$TOOLCHAIN_TAG already exists. Nothing to build."
    exit 0
fi
if ! echo "$probe" | grep -q ' 404 '; then
    echo "Unexpected registry response for $image:$TOOLCHAIN_TAG:" >&2
    echo "$probe" >&2
    exit 1
fi

mkdir -p /kaniko/.docker
basic=$(printf '%s:%s' "$CI_REGISTRY_USER" "$CI_REGISTRY_PASSWORD" | base64 | tr -d '\n')
printf '{"auths":{"%s":{"auth":"%s"}}}\n' "$CI_REGISTRY" "$basic" > /kaniko/.docker/config.json

# The build context is empty. The Dockerfile copies nothing in. The kaniko
# image has no /tmp and no mktemp directory to fall back on.
context=/kaniko/toolchain-context
mkdir -p "$context"
/kaniko/executor \
    --context "$context" \
    --dockerfile "$dockerfile" \
    --destination "$image:$TOOLCHAIN_TAG" \
    --digest-file /kaniko/toolchain-image.digest
echo "Pushed $image:$TOOLCHAIN_TAG as $image@$(cat /kaniko/toolchain-image.digest)"
