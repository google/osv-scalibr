# elfbinary Testdata

This directory stores raw `.rodata` (and `.data` for HAProxy) section dumps
extracted from real upstream `linux/amd64` container binaries via
`objcopy --dump-section`.

## Why Raw Section Dumps

Storing only raw non-executable section bytes keeps fixtures small (~4.5 MiB
total) and eliminates ELF headers and `.text` executable code from the
repository. At test time, `elfbinary_test.go` wraps these authentic section
dumps into minimal valid ELF64 containers using
`buildSyntheticELF64WithSections`.

## Pinned Upstream Sources

<!-- disableFinding(LINE_OVER_80) -->

| Output file(s) | Upstream image (`linux/amd64`) | License |
| --- | --- | --- |
| `nginx.rodata` | `docker.io/library/nginx@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8` (`nginx:alpine`, 1.31.11) | BSD-2-Clause |
| `redis-server.rodata` | `docker.io/library/redis@sha256:2f66de68111e64c3927859f158f8e666066dae2b97d9f82770a6f37a5aa1c335` (`redis:7.2-alpine`, 7.2.17) | BSD-3-Clause |
| `memcached.rodata` | `docker.io/library/memcached@sha256:4c944bcaa0bb9b3462be90c840be51e2beba0c92a3626b251d2a1c263540f3a2` (`memcached:alpine`, 1.6.46) | BSD-3-Clause |
| `haproxy.rodata`, `haproxy.data` | `docker.io/library/haproxy@sha256:41a4f3b35868f48abfb9627e7a4d488da2b81874a3c9d2e53b0d3493a09e31a1` (`haproxy:alpine`, 3.5.0) | GPLv2+ |
| `fluent-bit.rodata` | `cr.fluentbit.io/fluent/fluent-bit@sha256:7bdfa4519e1acb6e6283107618ed0c485598ab9cb02325939fc2b1196fced4c5` (`fluent/fluent-bit`, 5.2.1) | Apache-2.0 |
| `valkey-redis-server.rodata` | `docker.io/valkey/valkey@sha256:ae04a5023e8dcdcf6aee74542ca38e1e55769bad888e7b2fb99c232b6a63b21a` (`valkey/valkey:alpine`, fork-exclusion fixture) | BSD-3-Clause |
| `openresty-nginx.rodata` | `docker.io/openresty/openresty@sha256:40bf6cdb20f654a1c94478c9119dfe0ffa93f7e7f67cc7628cc5dc6e8b39dbd4` (`openresty/openresty:alpine`, 1.31.9.1, fork-exclusion fixture) | BSD-2-Clause / BSD-3-Clause |

<!-- enableFinding(LINE_OVER_80) -->

## Regenerating Fixtures

Requires `objcopy` (`binutils`) and either `podman` or `docker`:

```bash
# Run from the repository root (or run `bash gen_testdata.sh` from this directory):
cd extractor/filesystem/misc/elfbinary/testdata
bash gen_testdata.sh
```

Set `CONTAINER_RT=docker` (or `podman`) to force a specific container runtime.

## Adding a Fixture

1. Append a `dump_sections` call to `gen_testdata.sh` with a pinned
   `linux/amd64` `@sha256:` image digest, container binary path, output prefix,
   and ELF section(s) (`.rodata`, plus `.data` if `scanData` is enabled).
2. Update the table above with the output file(s), image digest, tag/version,
   and license.
3. Run `bash gen_testdata.sh` to generate the raw section dump(s).
4. Add the expected test case to `TestExtract_RealBinaries` in
   `elfbinary_test.go`.
