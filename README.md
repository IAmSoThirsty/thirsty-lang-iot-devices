# Thirsty-Lang IoT Devices

A from-scratch, loopback-only **room-sensor simulator** for Thirsty-Lang 0.9.25.
Two synthetic devices submit temperature and humidity measurements. A local
observer sees their current state; the operator can change a simulated sample
interval. There are no physical devices, actuators, remote endpoints, cloud
accounts or external messaging services.

## Run the integrated demo

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
tl-iot demo
```

The demo starts a real local service with an isolated SQLite database, assigns
disposable random credentials to four fixture identities, connects two sensor
clients, commits readings, changes the simulation interval, reads across the
authorized device pair, and reconnects one sensor. The old lease is rejected;
the new lease continues from the durable sequence. The final JSON shows both
readings and the observed logical sample interval. No shared credentials or
configuration are needed for this path.

## Inspect a persistent fixture

For manual testing, set **different** random base64url-safe fixture strings
(24–96 characters each) in `TL_IOT_SENSOR_A`, `TL_IOT_SENSOR_B`,
`TL_IOT_OPERATOR` and `TL_IOT_OBSERVER`. Use only synthetic fixture credentials.
Then run, in the fixture environment:

```sh
tl-iot serve --db ./room.sqlite3 --port 8765
```

In a second terminal with the matching fixture environment:

```sh
printf '{}' | tl-iot request connect --identity sensor-a --port 8765
printf '{}' | tl-iot request monitor --identity observer --port 8765
tl-iot registration
```

The connect response contains that fixture's current lease. Provide it through
`TL_IOT_LEASE` for that simulated sensor's reading, settings and peer calls.
Do not share that lease outside the fixture. The demo's summary and monitor
projection do not return leases or credentials.

The adapter binds only to `127.0.0.1`. It is deliberately a plaintext,
loopback fixture and does not claim network isolation, production tenancy,
device provisioning or hardware readiness. MQTT, CoAP, cloud-provider
integrations and physical-device tests are recorded as open in the
[feature ledger](feature-ledger.json). See the [wire and authority contract](contracts/iot.md).

Run the Linux integration suite after `python -m pip install ".[test]"`:
`IOT_INSTALLED=1 python tests/verify.py`.

MIT. The pinned Thirsty-Lang runtime is a separate dependency.
