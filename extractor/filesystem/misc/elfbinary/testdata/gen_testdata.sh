#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Regenerates the raw ELF .rodata/.data section dumps used by elfbinary_test.
# Storing only non-executable section bytes avoids checking in full ELF
# binaries; elfbinary_test wraps them into minimal ELF64 containers at test
# time via buildSyntheticELF64WithSections.
#
# Usage:
#   bash gen_testdata.sh
#   CONTAINER_RT=docker bash gen_testdata.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR

CONTAINER_RT="${CONTAINER_RT:-}"
if [[ -z "$CONTAINER_RT" ]]; then
  if command -v podman >/dev/null 2>&1; then
    CONTAINER_RT="podman"
  elif command -v docker >/dev/null 2>&1; then
    CONTAINER_RT="docker"
  else
    echo "error: podman or docker is required in PATH (or set CONTAINER_RT)" >&2
    exit 1
  fi
fi

if ! command -v objcopy >/dev/null 2>&1; then
  echo "error: objcopy (binutils) is required in PATH" >&2
  exit 1
fi

tmp_dir="$(mktemp -d)"
current_cid=""
cleanup() {
  if [[ -n "$current_cid" ]]; then
    "$CONTAINER_RT" rm -f "$current_cid" >/dev/null 2>&1 || true
  fi
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

dump_sections() {
  local image_ref="$1"
  local container_bin_path="$2"
  local out_prefix="$3"
  shift 3

  local bin_tmp="${tmp_dir}/${out_prefix}"
  current_cid="$("$CONTAINER_RT" create --platform linux/amd64 "$image_ref")"
  "$CONTAINER_RT" cp "${current_cid}:${container_bin_path}" "$bin_tmp"
  "$CONTAINER_RT" rm -f "$current_cid" >/dev/null
  current_cid=""

  local sec
  for sec in "$@"; do
    objcopy --dump-section "${sec}=${SCRIPT_DIR}/${out_prefix}${sec}" "$bin_tmp" /dev/null
  done
  rm -f "$bin_tmp"
}

# nginx:alpine (nginx 1.31.11, BSD-2-Clause)
dump_sections \
  "docker.io/library/nginx@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8" \
  "/usr/sbin/nginx" \
  "nginx" \
  ".rodata"

# redis:7.2-alpine (Redis 7.2.17, BSD-3-Clause)
dump_sections \
  "docker.io/library/redis@sha256:2f66de68111e64c3927859f158f8e666066dae2b97d9f82770a6f37a5aa1c335" \
  "/usr/local/bin/redis-server" \
  "redis-server" \
  ".rodata"

# memcached:alpine (memcached 1.6.46, BSD-3-Clause)
dump_sections \
  "docker.io/library/memcached@sha256:4c944bcaa0bb9b3462be90c840be51e2beba0c92a3626b251d2a1c263540f3a2" \
  "/usr/local/bin/memcached" \
  "memcached" \
  ".rodata"

# haproxy:alpine (HAProxy 3.5.0, GPLv2+; scanData enabled so both .rodata and .data are needed)
dump_sections \
  "docker.io/library/haproxy@sha256:41a4f3b35868f48abfb9627e7a4d488da2b81874a3c9d2e53b0d3493a09e31a1" \
  "/usr/local/sbin/haproxy" \
  "haproxy" \
  ".rodata" ".data"

# fluent/fluent-bit (Fluent Bit 5.2.1, Apache-2.0)
dump_sections \
  "cr.fluentbit.io/fluent/fluent-bit@sha256:7bdfa4519e1acb6e6283107618ed0c485598ab9cb02325939fc2b1196fced4c5" \
  "/fluent-bit/bin/fluent-bit" \
  "fluent-bit" \
  ".rodata"

# valkey/valkey:alpine (Valkey, BSD-3-Clause; fork-exclusion test fixture)
dump_sections \
  "docker.io/valkey/valkey@sha256:ae04a5023e8dcdcf6aee74542ca38e1e55769bad888e7b2fb99c232b6a63b21a" \
  "/usr/local/bin/valkey-server" \
  "valkey-redis-server" \
  ".rodata"

# openresty/openresty:alpine (OpenResty, BSD-2-Clause/BSD-3-Clause; fork-exclusion test fixture)
dump_sections \
  "docker.io/openresty/openresty@sha256:40bf6cdb20f654a1c94478c9119dfe0ffa93f7e7f67cc7628cc5dc6e8b39dbd4" \
  "/usr/local/openresty/nginx/sbin/nginx" \
  "openresty-nginx" \
  ".rodata"
