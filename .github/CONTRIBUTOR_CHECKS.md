# Verifying an Xray-core contribution

Use [CONTRIBUTING.md](../CONTRIBUTING.md) for the rules on proposing and
submitting changes. Choose checks based on the behavior your patch affects.

## Establish the baseline

1. Record the revision and affected component. Link the issue or accepted
   proposal where required. For a bug, include the smallest configuration or
   input that triggers it, the expected result, and what actually happens.
   Follow the relevant input from the real entry point to the observable result.
2. Compare the baseline with the final candidate under the same conditions.
   For a regression test, verify when practical that it fails for the expected
   reason on the baseline and passes after the fix. Add a nearby working case
   when the change could break it. A behavior-preserving refactor should pass
   the same behavior checks on both revisions.
3. Use the smallest test that exercises the changed path. Reuse an existing
   test file or scenario when it fits. Use an integration scenario when the
   behavior depends on components running together. Keep tests bounded. For
   errors involving close, cancellation, or replacement, exercise the ordering
   that triggers the error and check what the caller observes.

## Repository map

| Path | Start here for |
| --- | --- |
| [`main/`](../main) and [`core/`](../core) | CLI entry point and instance lifecycle |
| [`infra/conf/`](../infra/conf) | JSON configuration, defaults, and conversion to runtime configuration |
| [`app/`](../app) | Routing, DNS, dispatch, and inbound or outbound managers |
| [`proxy/`](../proxy) and [`transport/internet/`](../transport/internet) | Protocol and transport behavior |
| [`common/`](../common) | Shared functionality, including pooled buffers in `common/buf` |
| [`testing/scenarios/`](../testing/scenarios) | End-to-end scenarios |

## Choose a check

| Change | Evidence to collect |
| --- | --- |
| Bug fix | The trigger and observable failure on the baseline. The same check on the final revision, with a nearby working case where relevant. |
| Config, defaults, or API | Exercise the option through the code that uses it. Check omitted and explicit values if defaults changed. Check existing supported configurations or clients when their behavior can change. |
| Shared code or cleanup | Follow affected callers and record who owns connections, goroutines, and pooled buffers. For close or replacement bugs, check that old work stops and active work still succeeds. Use a targeted race run where shared state is affected and the target supports it. |
| Refactor | Name the operation or responsibility removed and the paths that still do it. Use the same observable checks before and after. |
| Wire behavior | Test old client with new server and new client with old server. Record both revisions, configuration, and actual traffic delivered. Record intentional breaks and affected versions. |
| Performance | Compare baseline and candidate on the same workload, environment, and configuration. Check correct delivery as well as the relevant metric, such as latency, throughput, CPU, or memory. Record workload size, sampling, and results. |
| OS or architecture-specific code | Identify the affected `GOOS`, `GOARCH`, and build options. State which targets built and on which targets the behavior was exercised. For conversions to `int`, check the value range on 32-bit targets, especially for durations and timestamps. |
| Documentation | Verify links, paths, and commands against the selected revision. Check that readers can reach the guide from the documented entry point. |

## Local commands and CI

Run commands from the repository root with a Go toolchain that meets
[`go.mod`](../go.mod). For example:

```sh
go test ./app/router -run '^TestRoutingRule$' -count=1 -v
go vet ./app/router
```

Replace the example package and test name with the ones that cover your
change. The first command reruns the selected test without using a cached
result. Check that the test actually ran. Use `go build ./...` when a local
package build is relevant. For a CLI binary, use the commands under
[compilation](../README.md#one-line-compilation).

The [test workflow](workflows/test.yml) is the reference for CI commands and
test targets. At present it checks formatting and generated protobuf files
and runs `go tool gotestsum --format testname -- -timeout 1h ./...` on Windows,
Linux, and macOS. Check the run for your revision and record which jobs
actually executed. To run the suite locally without the CI reporter, use
`go test -timeout 1h ./...`. The [release workflow](workflows/release.yml)
defines the release build targets. A cross-build checks compilation for a
target. Runtime behavior on that target requires a run there.

To check formatting or generated protobuf output locally, use the commands
from the test workflow:

```sh
go run ./infra/vformat/main.go -mode check -pwd ./
go run ./infra/vprotogen/main.go -mode check -pwd ./
```

For a protobuf change, edit the source `.proto` files, run
`go run ./infra/vprotogen/main.go -mode generate -pwd ./`, and review the
generated Go diff.

Some tests need GeoIP and GeoSite data. Use the files from the `release` branch
of `XTLS/Xray-rules-dat`, following the
[scheduled assets workflow](workflows/scheduled-assets-update.yml):

| Source file | Local path | SHA-256 reference |
| --- | --- | --- |
| [geoip/geoip-lite.dat](https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release/geoip/geoip-lite.dat) | `resources/geoip.dat` | [Checksum](https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release/geoip/geoip-lite.dat.sha256sum) |
| [geosite/geosite.dat](https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release/geosite/geosite.dat) | `resources/geosite.dat` | [Checksum](https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release/geosite/geosite.dat.sha256sum) |

Verify both digests and keep the same files for before/after comparisons.
On Windows, `Get-FileHash -Algorithm SHA256 resources/geoip.dat` prints the
digest to compare. When a check depends on an unavailable asset, external
service, or platform, record that limitation and any focused checks you ran.

## Report the result

In the PR description, include the fields that apply to the change. For a
documentation change, describe what readers need and how you verified the
instructions:

```text
Issue or accepted proposal:
Observed behavior and affected entry point:
What changed and compatibility impact:
Baseline and final revisions:
Checks (command or scenario, environment, and result):
Relevant failed, skipped, or unrun checks and reason:
```

Link relevant CI runs or include a short result that another contributor can
repeat. Follow [CONTRIBUTING.md](../CONTRIBUTING.md) and the
[PR template](PULL_REQUEST_TEMPLATE.md) for authorship and AI disclosure.
Follow [SECURITY.md](../SECURITY.md) for the appropriate reporting channel.
