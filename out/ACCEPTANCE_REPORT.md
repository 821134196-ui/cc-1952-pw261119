# FK-CERT/1 acceptance report (task 2611)

- Generated (UTC): 2026-12-11T07:12:43Z
- Python: 3.11.2 (`python3 -I`, stdlib only)
- Platform: Linux-6.6.87.2-microsoft-standard-WSL2-x86_64-with-glibc2.36
- Work dir (large artifacts): `/tmp/fkpp-acceptance`
- **Result: ALL CHECKS PASSED** (87 checks)

## Resource / performance gates

RSS is the child's own `/proc/<pid>/status VmHWM` peak (10 ms sampler; per-mm, reset at exec), not inherited `ru_maxrss` accounting.

| gate | measured | limit | pass |
|---|---:|---:|:---:|
| flagship 1,048,576-point round peak RSS (VmHWM) | 51.9 MiB | 520 MiB | ✅ |
| flagship round wall (pinned 2 CPU) | 12.47 s | — | — |
| 100k cert re-verification external wall runs (s) | 2.217, 2.187, 2.471 | median ≤ 3.0 s | ✅ |
| 100k verifier peak RSS (VmHWM, max of runs) | 177.8 MiB | 520 MiB | ✅ |

## Checks

| stage | check | result | detail |
|---|---|:---:|---|
| build | ./build.sh zero-warning build of both binaries | PASS | rc=0 wall=31.8s [build] using compiler: /home/node/.local/bin/g++ clang version 18.1.6 (https://github.com/ziglang/zig-bootstrap 98bc6bf4fc4009888d33941daf6b600d20a42a56) [build] compiling cert_verifier ... [build] compi |
| selftest | cert_verifier selftest | PASS | rc=0 [selftest] bigint / rational   ok   bigint multiplication   ok   bigint single-limb division (1e30/3)   ok   bigint multi-limb division round-trip   ok   bigint division a<b   ok   bigint exact multi-limb division   |
| selftest | fkpp_solve selftest | PASS | rc=0  digits is zero [selftest] sha256 / crc   ok   sha256(empty)   ok   sha256(abc)   ok   crc32(123456789) [selftest] crossing semantics (the four required edge classes)   ok   E1 plateau -> one component   ok   E1 kin |
| standalone | cert_verifier help runs from /tmp and exits 0 | PASS | cert_verifier — FK-CERT/1 threshold-crossing certificate verifier  USAGE   cert_verifier selftest   cert_verifier verify <cert-file\|dir\|.jsonl\|.fkcb>... [options]  OPTIONS   --jobs N          parallel workers (default |
| edge-generate | fkpp_solve edgecases emits 6 fixtures, self-verify 6/6 | PASS | rc=0 [edgecases] wrote 6 fixtures to /tmp/fkpp-acceptance/edge/certs (self-verify accepted=6 failed=0) {   "tool": "fkpp_solve",   "command": "edgecases",   "out_dir": "/tmp/fkpp-acceptance/edge",   "fixtures": 6,   "sel |
| edge-layout | 6 pretty certs + certificates.jsonl + certs.fkcb | PASS | pretty=6 |
| edge-verify | standalone verifier rational: 18/18 units accepted (6 files x 3 encodings) | PASS | rc=0 summary={'tool': 'cert_verifier', 'engine': 'rational', 'jobs': 2, 'files': 8, 'certificates': 18, 'accepted': 18, 'rejected': 0, 'corrupt': 0, 'wall_seconds': 0.00162039, 'throughput_per_second': 11108.436857793495 |
| edge-both | dual rational+directed engine: 18/18 accepted and directed consistent | PASS | rc=0 rows=18 reasons=[] |
| edge-checksum | Python canonical SHA-256 reproduces checksum of E1-plateau.fkcert.json | PASS | got=1d20716d17cee98f expect=1d20716d17cee98f |
| edge-oracle-E1-plateau | Fraction PL oracle accepts E1-plateau | PASS |  |
| edge-topology-E1-plateau | E1-plateau: exact topology threshold-plateau [('0.3', '0.6')] | PASS | got kinds=['threshold-plateau'] ends=[('3/10', '3/5')] |
| edge-tokens-E1-plateau | E1-plateau: verifier p=18 bounds/indices equal independent Python formatting | PASS | [["0.300000000000000000", "0.600000000000000000"]] |
| edge-scope-E1-plateau | E1-plateau: discrete-only scope + explicit no-PDE disclaimer | PASS | {"scope": "discrete-interpolation-only", "continuous_pde_guarantee": false, "statement": "This certificate encloses threshold intersections of the declared piecewise-linear interpolation of the encoded discrete samples o |
| edge-checksum | Python canonical SHA-256 reproduces checksum of E2a-graze-overshoot.fkcert.json | PASS | got=f326f4257f636852 expect=f326f4257f636852 |
| edge-oracle-E2a-graze-overshoot | Fraction PL oracle accepts E2a-graze-overshoot | PASS |  |
| edge-topology-E2a-graze-overshoot | E2a-graze-overshoot: exact topology interior-crossing [('0.4375', '0.4375'), ('0.5625', '0.5625')] | PASS | got kinds=['interior-crossing', 'interior-crossing'] ends=[('7/16', '7/16'), ('9/16', '9/16')] |
| edge-tokens-E2a-graze-overshoot | E2a-graze-overshoot: verifier p=18 bounds/indices equal independent Python formatting | PASS | [["0.437500000000000000", "0.437500000000000000"], ["0.562500000000000000", "0.562500000000000000"]] |
| edge-scope-E2a-graze-overshoot | E2a-graze-overshoot: discrete-only scope + explicit no-PDE disclaimer | PASS | {"scope": "discrete-interpolation-only", "continuous_pde_guarantee": false, "statement": "This certificate encloses threshold intersections of the declared piecewise-linear interpolation of the encoded discrete samples o |
| edge-checksum | Python canonical SHA-256 reproduces checksum of E2b-node-touch.fkcert.json | PASS | got=2a45ea5017cec7aa expect=2a45ea5017cec7aa |
| edge-oracle-E2b-node-touch | Fraction PL oracle accepts E2b-node-touch | PASS |  |
| edge-topology-E2b-node-touch | E2b-node-touch: exact topology node-touch [('0.5', '0.5')] | PASS | got kinds=['node-touch'] ends=[('1/2', '1/2')] |
| edge-tokens-E2b-node-touch | E2b-node-touch: verifier p=18 bounds/indices equal independent Python formatting | PASS | [["0.500000000000000000", "0.500000000000000000"]] |
| edge-scope-E2b-node-touch | E2b-node-touch: discrete-only scope + explicit no-PDE disclaimer | PASS | {"scope": "discrete-interpolation-only", "continuous_pde_guarantee": false, "statement": "This certificate encloses threshold intersections of the declared piecewise-linear interpolation of the encoded discrete samples o |
| edge-checksum | Python canonical SHA-256 reproduces checksum of E3-coincident-row-511.fkcert.json | PASS | got=dc19bc905c06d042 expect=dc19bc905c06d042 |
| edge-oracle-E3-coincident-row-511 | Fraction PL oracle accepts E3-coincident-row-511 | PASS |  |
| edge-topology-E3-coincident-row-511 | E3-coincident-row-511: exact topology node-touch [('4', '4')] | PASS | got kinds=['node-touch'] ends=[('4', '4')] |
| edge-tokens-E3-coincident-row-511 | E3-coincident-row-511: verifier p=18 bounds/indices equal independent Python formatting | PASS | [["4.000000000000000000", "4.000000000000000000"]] |
| edge-scope-E3-coincident-row-511 | E3-coincident-row-511: discrete-only scope + explicit no-PDE disclaimer | PASS | {"scope": "discrete-interpolation-only", "continuous_pde_guarantee": false, "statement": "This certificate encloses threshold intersections of the declared piecewise-linear interpolation of the encoded discrete samples o |
| edge-checksum | Python canonical SHA-256 reproduces checksum of E3-coincident-row-512.fkcert.json | PASS | got=14577439f65542d4 expect=14577439f65542d4 |
| edge-oracle-E3-coincident-row-512 | Fraction PL oracle accepts E3-coincident-row-512 | PASS |  |
| edge-topology-E3-coincident-row-512 | E3-coincident-row-512: exact topology node-touch [('4', '4')] | PASS | got kinds=['node-touch'] ends=[('4', '4')] |
| edge-tokens-E3-coincident-row-512 | E3-coincident-row-512: verifier p=18 bounds/indices equal independent Python formatting | PASS | [["4.000000000000000000", "4.000000000000000000"]] |
| edge-scope-E3-coincident-row-512 | E3-coincident-row-512: discrete-only scope + explicit no-PDE disclaimer | PASS | {"scope": "discrete-interpolation-only", "continuous_pde_guarantee": false, "statement": "This certificate encloses threshold intersections of the declared piecewise-linear interpolation of the encoded discrete samples o |
| edge-checksum | Python canonical SHA-256 reproduces checksum of E4-negative-zero-boundary.fkcert.json | PASS | got=9d2342f66ed8535d expect=9d2342f66ed8535d |
| edge-oracle-E4-negative-zero-boundary | Fraction PL oracle accepts E4-negative-zero-boundary | PASS |  |
| edge-topology-E4-negative-zero-boundary | E4-negative-zero-boundary: exact topology interior-crossing [('0.625', '0.625')] | PASS | got kinds=['interior-crossing'] ends=[('5/8', '5/8')] |
| edge-tokens-E4-negative-zero-boundary | E4-negative-zero-boundary: verifier p=18 bounds/indices equal independent Python formatting | PASS | [["0.625000000000000000", "0.625000000000000000"]] |
| edge-scope-E4-negative-zero-boundary | E4-negative-zero-boundary: discrete-only scope + explicit no-PDE disclaimer | PASS | {"scope": "discrete-interpolation-only", "continuous_pde_guarantee": false, "statement": "This certificate encloses threshold intersections of the declared piecewise-linear interpolation of the encoded discrete samples o |
| edge-E4-negzero | E4 encodes literal -0.0 whose exact rational value is zero | PASS | first value token='-0.0' raw_has_-0.0=True |
| edge-E3-coincident | E3 twins: identical geometry/data canonical bytes; distinct line id, cert id and checksum | PASS | geometry_equal=True line_ids={'E3-coincident-row-512', 'E3-coincident-row-511'} cert_ids={'EDGE-E3-COINCIDENT-ROW-511', 'EDGE-E3-COINCIDENT-ROW-512'} checksums_distinct=True |
| edge-manifest | edge_manifest.json lists 6 fixtures with expected oracle values | PASS | {'manifest': 'edge-case-fixtures', 'generated_utc': '2026-12-11T07:12:21Z', 'contract': 'FK-CERT/1 piecewise-linear-v1; expected values independently recomputable with exact fractions', 'fixtures': [{ |
| fuzz-rational | 240 random signed certs all accepted by exact rational kernel | PASS | rc=0 summ={'tool': 'cert_verifier', 'engine': 'rational', 'jobs': 2, 'files': 1, 'certificates': 240, 'accepted': 240, 'rejected': 0, 'corrupt': 0, 'wall_seconds': 0.007230007, 'throughput_per_second': 33194.98860789485, |
| fuzz-oracle | Python Fraction topology + p=18 tokens match every fuzz verdict | PASS | [] |
| fuzz-directed | 240 random certs pass strict raw-box directed containment (no lossy-string false negatives) | PASS | bad=[] |
| fuzz-mixed-isolation | JSONL batch: narrowed->missing-enclosure, spurious->spurious-interval, byte-flip->corrupt; 20 good lines still accepted | PASS | [(21, 'rejected', ['missing-enclosure: recomputed node-touch component [0.200000000000000000, 0.200000000000000000] is not covered by any accepted interval']), (22, 'rejected', ['spurious-interval: claimed [1000000.00000 |
| tamper-byteflip | single flipped byte -> corrupt only that cert; neighbour accepted; batch continues | PASS | bad=('corrupt', ['checksum mismatch (certificate corrupted or canonically re-encoded)']) good=accepted err= |
| tamper-narrowed | valid checksum but claim narrowed off the component -> rejected missing-enclosure | PASS | rc=2 reasons=['missing-enclosure: recomputed node-touch component [0.500000000000000000, 0.500000000000000000] is not covered by any accepted interval'] err= |
| tamper-spurious | re-checksummed certificate with a claim covering no component -> rejected spurious-interval | PASS | reasons=['spurious-interval: claimed [0.100000000000000000, 0.200000000000000000] contains no threshold component under piecewise-linear-v1'] err= |
| tamper-e3-twin | corrupt one coincident E3 line: its twin (same geometry/data) accepted, only the corrupted probe line fails | PASS | rows=[('E3-row-511.fkcert.json', 'E3-coincident-row-511', 'accepted'), ('E3-row-512-bad.fkcert.json', '', 'corrupt')] err= |
| tamper-jsonl-line | one corrupted JSONL line -> corrupt at #line-3; other 5 lines accepted | PASS | statuses={2: 'accepted', 1: 'accepted', 3: 'corrupt', 4: 'accepted', 6: 'accepted', 5: 'accepted'} err= |
| tamper-fkcb-frame | FKCB CRC flip on frame 5: only that frame corrupt (crc32 mismatch), frames 0..4 accepted | PASS | last=('corrupt', ['crc32 mismatch (frame corrupted)']) n=6 err= |
| tamper-truncated-bundle | truncated FKCB yields a per-frame truncated error and earlier frames accept | PASS | rows=[('edge-truncated.fkcb#frame-0', 'accepted', []), ('edge-truncated.fkcb#frame-2', 'accepted', []), ('edge-truncated.fkcb#frame-1', 'accepted', []), ('edge-truncated.fkcb#frame-3', 'accepted', []), ('edge-truncated.f |
| tamper-100k-frame | 100k FKCB with one flipped frame payload: 99999 accepted, 1 corrupt, batch completes and stays fast | PASS | rc=2 wall=2.01s rss=178MiB summ={'tool': 'cert_verifier', 'engine': 'rational', 'jobs': 2, 'files': 1, 'certificates': 100000, 'accepted': 99999, 'rejected': 0, 'corrupt': 1, 'wall_seconds': 1.991473224, 'throughput_per_ |
| flagship-run | 1,048,576-point round exits 0 pinned to 2 CPUs | PASS | rc=0 wall=12.47s   step 256/1280 t=160.000 VmRSS=18.4 MiB   step 512/1280 t=320.000 VmRSS=18.4 MiB   step 768/1280 t=480.000 VmRSS=18.4 MiB   step 1024/1280 t=640.000 VmRSS=18.4 MiB   step 1280/1280 t=800.000 VmRSS=18.4  |
| flagship-rss | compute+issuance round peak RSS <= 520 MiB (child VmHWM) | PASS | /proc/<pid>/status VmHWM peak=51.9 MiB (limit 520 MiB) |
| flagship-report | report.json records 1024x1024 and within_520_mib | PASS | grid=1048576 resources={'peak_rss_bytes': 54394880, 'peak_rss_mib': 51.875, 'current_rss_bytes': 24940544, 'limit_mib': 520, 'within_520_mib': True} |
| flagship-selfcheck | in-process issuance self-verification 9/9 accepted | PASS | {"engine": "rational", "accepted": 9, "rejected": 0, "verdicts": [{"probe_id": "H-row-256", "status": "accepted"}, {"probe_id": "H-row-384", "status": "accepted"}, {"probe_id": "H-row-512", "status": "accepted"}, {"probe |
| record-rounding | rounding_error.json: independent double/long-double shadow + directed cross-check, directed_mismatches=0, all probes consistent, slacks outward | PASS | mismatches=0 checked=16 gmax=1.7755436877708863e-15 dc_all=True slack_nonneg=True |
| record-discretization | discretization_error.json: nested 512^2 coarse comparison with mapped shared nodes and per-crossing shifts, explicitly diagnostic (not a PDE guarantee) | PASS | probes=9 shifts=16 agg_max=0.5241964335450642 |
| flagship-layout | 9 pretty certs + 9 JSONL lines + FKCB count 9 | PASS | pretty=9 jsonl=9 cb=9 |
| flagship-verify-rational | standalone rational verifier accepts all 27 flagship units (9 x 3 encodings) | PASS | rc=0 summ={'tool': 'cert_verifier', 'engine': 'rational', 'jobs': 2, 'files': 11, 'certificates': 27, 'accepted': 27, 'rejected': 0, 'corrupt': 0, 'wall_seconds': 0.019812931, 'throughput_per_second': 1362.7463801292197, |
| flagship-verify-both | standalone dual-engine verifier accepts all 27 flagship units with directed consistency | PASS | rc=0 rows=27 bad=[] |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of H-row-256.fkcert.json | PASS | got=c2e59a49748214c4 expect=c2e59a49748214c4 |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of H-row-384.fkcert.json | PASS | got=07b5eea039c6e5fa expect=07b5eea039c6e5fa |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of H-row-512.fkcert.json | PASS | got=33f630e4cc826030 expect=33f630e4cc826030 |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of H-row-640.fkcert.json | PASS | got=22f3ab43ffbaa540 expect=22f3ab43ffbaa540 |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of H-row-768.fkcert.json | PASS | got=20977c6347ec2a20 expect=20977c6347ec2a20 |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of H-row-896.fkcert.json | PASS | got=ea7f97e89edf4325 expect=ea7f97e89edf4325 |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of V-col-256.fkcert.json | PASS | got=fde83428f4baeade expect=fde83428f4baeade |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of V-col-512.fkcert.json | PASS | got=c01c4987a6fdfa84 expect=c01c4987a6fdfa84 |
| flagship-checksum | Python canonical SHA-256 reproduces checksum of V-col-768.fkcert.json | PASS | got=1ec6473a19e0f113 expect=1ec6473a19e0f113 |
| flagship-oracle | Python Fraction oracle reproduces all 9 flagship certs: checksums, exact p=18 bounds, anchor roots and 1024-reflection symmetry | PASS |  |
| pin-v1-registry | flagship v1/0.5 certs accepted under metrics_v1.json (embedded threshold pinned) | PASS | rc=0 summ={'tool': 'cert_verifier', 'engine': 'rational', 'jobs': 2, 'files': 11, 'certificates': 27, 'accepted': 27, 'rejected': 0, 'corrupt': 0, 'wall_seconds': 0.024094921, 'throughput_per_second': 1120.5681064486578, |
| pin-v2-knows-v1 | flagship v1/0.5 certs accepted under metrics_v2.json (embedded threshold pinned) | PASS | rc=0 summ={'tool': 'cert_verifier', 'engine': 'rational', 'jobs': 2, 'files': 11, 'certificates': 27, 'accepted': 27, 'rejected': 0, 'corrupt': 0, 'wall_seconds': 0.024631189, 'throughput_per_second': 1096.1711998555977, |
| pin-v2-retired-v1 | flagship v1/0.5 certs accepted under metrics_v2_retired_v1.json (embedded threshold pinned) | PASS | rc=0 summ={'tool': 'cert_verifier', 'engine': 'rational', 'jobs': 2, 'files': 11, 'certificates': 27, 'accepted': 27, 'rejected': 0, 'corrupt': 0, 'wall_seconds': 0.022685063, 'throughput_per_second': 1190.2104922521046, |
| pin-edge-old-certs | E1-E4 v1 certs still adjudicated at embedded thresholds under the retired-v1 registry with directed consistency | PASS | rc=0 summ={'tool': 'cert_verifier', 'engine': 'both', 'jobs': 2, 'files': 8, 'certificates': 18, 'accepted': 18, 'rejected': 0, 'corrupt': 0, 'wall_seconds': 0.001713593, 'throughput_per_second': 10504.244590168144, 'pea |
| pin-known-version-conflict | known metric version with conflicting registry threshold -> rejected metric-registry-mismatch (registry cross-check active) | PASS | rc=2 mismatch_rows=27 summ={'tool': 'cert_verifier', 'engine': 'rational', 'jobs': 2, 'files': 11, 'certificates': 27, 'accepted': 0, 'rejected': 27, 'corrupt': 0, 'wall_seconds': 0.013789219, 'throughput_per_second': 19 |
| bench-generate | reusing existing 100k corpus /tmp/fkpp-bench-100k.fkcb | PASS | size=149.9 MiB |
| bench-header | corpus is FKCB v1 with count=100000 | PASS | magic=b'FKCB' ver=1 count=100000 |
| bench100k-run1 | 100k re-verification run 1: all accepted; external wall 2.217s; RSS 178 MiB | PASS | rc=0 wall=2.217 internal=2.200911272 rss=177.8MiB summ={'accepted': 100000, 'rejected': 0, 'corrupt': 0} err= |
| bench100k-run2 | 100k re-verification run 2: all accepted; external wall 2.187s; RSS 177 MiB | PASS | rc=0 wall=2.187 internal=2.173732979 rss=177.4MiB summ={'accepted': 100000, 'rejected': 0, 'corrupt': 0} err= |
| bench100k-run3 | 100k re-verification run 3: all accepted; external wall 2.471s; RSS 177 MiB | PASS | rc=0 wall=2.471 internal=2.459468577 rss=177.2MiB summ={'accepted': 100000, 'rejected': 0, 'corrupt': 0} err= |
| bench100k-gate | median of 3 pinned runs <= 3.0 s (measured median 2.217 s, min 2.187, max 2.471); peak RSS <= 520 MiB | PASS | runs=[2.217, 2.187, 2.471] rss_mib=[177.8, 177.4, 177.2] |
| docs-readme | README.md exists and documents build/CLI/gates | PASS | missing=[] |
| docs-spec | docs/CERTIFICATE_SPEC.md documents schema, canonical checksum, framing/CRC, both kernels and the discrete-only scope | PASS | missing=[] |
| cli-help | cert_verifier verify --help documents --engine/--metrics/--results and exit codes | PASS | cert_verifier — FK-CERT/1 threshold-crossing certificate verifier  USAGE   cert_verifier selftest   cert_verifier verify <cert-file\|dir\|.jsonl\|.fkcb>... [options]  OPTIONS   --jobs N          parallel workers (default |
| solver-help | fkpp_solve help lists run/edgecases/bench | PASS | fkpp_solve — Fisher-KPP 2D solver + FK-CERT/1 issuer  USAGE   fkpp_solve selftest   fkpp_solve run --config <config.json> --out <dir> [options]   fkpp_solve edgecases --out <dir> [--jobs N] [--json]   fkpp_solve bench -- |
