# Synthetic IoT contract

## Requests

All operations are local HTTP POSTs to `/v1/<operation>` with
`Content-Type: application/json`, a canonical loopback Host, one fixture
identity in `X-Fixture-Identity`, and a matching Authorization bearer.
Sensor reads/writes other than connect require `X-Fixture-Lease`.
The client uses a new HTTP connection per request; the application lease is
independent of TCP and replaced by a successful connect. The new lease does
not reset the sensor's persisted sequence.

| Operation | Authorized fixture | Body | Effect |
| --- | --- | --- | --- |
| connect | sensor-a, sensor-b | {} | Rotate that device's lease; return expected next sequence |
| reading | Same sensor with current lease | seq, temperature_milli_c, humidity_bp | Persist the exact next sample |
| settings | Same sensor with current lease | {} | Read own simulated interval and revision |
| peer | Either sensor with current lease | device | Read latest sample from the other authorized fixture |
| config | operator | device, sampling_sec, revision | Change that simulated interval if the revision matches |
| monitor | observer, operator | {} | Read a fresh snapshot of both fixture devices |

Each body has exactly the documented fields. A reading's sequence is a positive
integer, temperature is -30000 to 70000 milli-degrees Celsius, and humidity is
0 to 10000 basis points. The interval is an integer from 5 to 3600 seconds.
Wall-clock time is not a sensor input: the shipped demo advances a synthetic
clock by the configured interval, with reproducible value fixtures. Leases
rotate on reconnect and are invalid after a service restart, while SQLite
retains sequence, revision, samples and committed audit rows.

Transport validation rejects malformed UTF-8/JSON, duplicate fields, oversized
bodies, chunked requests, unusual browser origins and noncanonical hosts. HTTP
error statuses are 400 for bad data, 401 for identity or lease failure, 403 for
out-of-scope authority, 409 for stale sequence/revision, and 503 for unavailable
gates or storage. Requests are restricted to this application protocol; no
MQTT/CoAP broker, telemetry forwarding, cloud dependency or physical I/O is opened.

## Authority at the effect boundary

The Python host supplies only fixture identity, booleans derived from local
credential/lease hashes, and bounded typed request facts to the pinned native
guest. It removes the fixture credential variables from the guest environment.
Thirsty-Lang decides role, peer scope, link binding, input values and revision
or sequence requirements. A changed TARL policy or a failed runtime cannot
produce an authorization. Guest permissions are limited to reading stdin and
writing stdout with standard JSON and collections helpers.

A single SQLite transaction reads current state, invokes the guest, and
appends a durable audit row **before** the approved write. No write is applied
after a denial. Audit insertion failure, storage error or effect failure rolls
the transaction back, including the row. The SQLite commit is the
atomic boundary. The host retains the latest 256 readings per fixture;
committed audit rows are not purged. This reference does not include
production retention, secure hardware, TLS provisioning or an audit signature.

## Receipts

Every routed request reaching the gate has a HAP-1 result receipt bound to
the interpreted authority, bounded input, adapter and TARL policy hashes.
Credential values and lease strings are excluded from the receipt input, and
lease-bearing responses are excluded from the receipt output hash. Successful
writes name an audit row; read-only and denied calls have no durable audit
reference. Failure responses identify the decision/effect state, not raw
exceptions or credentials. Malformed wire input may be refused before a
HAP-1 request can be assembled. A receipt is not a signature or proof of
physical origin.
