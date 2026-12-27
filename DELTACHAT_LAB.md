# Delta Chat lab: an early prototype

Question: can an unmodified Delta Chat core get through a blocked network with
SeyLock, using nothing but its own proxy setting?

In this lab, yes. It is a prototype on one computer, not a product and not a
field measurement.

## What runs

| Part | How |
|---|---|
| Delta Chat | **Real.** The published core, `deltachat-rpc-server` 2.73.0, not modified. It is given a SOCKS5 address through its ordinary proxy setting. |
| Mail server | **Real.** A public chatmail server on the internet. Two empty test profiles write to each other. |
| SeyLock | The `stream-preview` feature: a local SOCKS5 entry (`src/stream.rs`) with a signed list of three ways: `direct`, `ip` and `proxy`. |
| Volunteer proxy | A program on the same computer: TLS outside, the application's own TLS inside. Its certificate comes from a lab authority (`lab-roots`). |
| The blocking | **Simulated.** A gateway on the same computer reads the server name in each TLS ClientHello and applies the filter. No packets are dropped by a kernel or by a provider. Both modes, with SeyLock and without, go through the same gateway. |

Profile A is behind the gateway. Profile B has an open network. In each run
A's connections are cut, A is started again, and each side sends one message.

## Filters

- `open`: nothing is blocked.
- `name`: a ClientHello with the server's name gets no answer.
- `address`: a TCP connection to the server's address gets no answer.
- `june`: more than 3 handshakes to one name, less than 400 ms apart, within
  60 s, freeze that name for 120 s. This follows a public description of a
  filter seen in June 2026 (<https://habr.com/ru/articles/1044396/>). Its other
  two conditions, a suspicious address and a suspicious fingerprint, are taken
  as met.
- `later-name`: both sides exchange messages first, then `name` comes on and
  open connections are cut.

## Results

27 December 2026, macOS. "Sent" is the time from A's start (for `later-name`,
from the moment the filter comes on) until B has A's message; "received" is
the time until A has B's.

| Filter | SeyLock | Both messages arrived | Sent, s: median (range) | Received, s: median (range) | Way used |
|---|---|---:|---:|---:|---|
| `open` | without | 5 of 5 | 0.8 (0.7–0.9) | 0.6 (0.5–0.9) | – |
| `open` | with | 5 of 5 | 1.3 (1.3–1.4) | 0.6 (0.5–0.7) | `direct` 5 |
| `name` | without | 0 of 3 | never | never | – |
| `name` | with | 10 of 10 | 1.8 (1.7–2.1) | 1.1 (1.0–1.2) | `proxy` 10 |
| `address` | without | 0 of 3 | never | never | – |
| `address` | with | 10 of 10 | 1.8 (1.2–1.9) | 1.1 (1.0–1.6) | `proxy` 10 |
| `june` | without | 5 of 5 | 0.8 (0.7–0.8) | 0.6 (0.5–0.6) | – |
| `june` | with | 5 of 5 | 1.3 (1.3–1.3) | 0.6 (0.5–0.6) | `direct` 3, `proxy` 2 |
| `later-name` | without | 0 of 3 | never | never | – |
| `later-name` | with | 3 of 3 | 30.8 (30.8–30.8) | 1.7 (1.2–1.9) | `proxy` 3 |

A run without SeyLock was given 40 s (`open` and `june`: 30 s).

What the table does not show:

- **Without SeyLock the outcome of `name` and `address` is known in advance.**
  The filter closes every way to the server, and the core has only those. The
  runs confirm that the filter works. A user who finds a working proxy and
  types it in by hand also gets through; SeyLock's part is to have the ways
  ready in a signed list and to switch without the user.
- **`june` showed no difference.** On a cold start this core opened 2
  connections to the server, which is below that filter's limit, so it was not
  blocked in either mode. SeyLock kept handshakes to one name about 500 ms
  apart; that this helps against the real filter is not shown here.
- **SeyLock costs about half a second on an open network** when sending from a
  cold start, because of that same gap.
- **After a sudden block, sending took about 31 s.** The core itself waits
  30 s before it retries a failed send. Receiving came back in under 2 s.

## Limits

- One computer, one network, one server, one version of the core, few runs.
- The volunteer proxy is on the same computer, so its times are lower than
  with a real one.
- Only the core was tested, not the Android application. SimpleX was not
  tested.
- The prototype carries only TLS that starts at once, only to services named
  in the list. It has not been reviewed or fuzzed, and it is not part of any
  release.

## Repeat it

```sh
python3 -m pip download --no-deps -d core deltachat-rpc-server==2.73.0
python3 -m zipfile -e core/*.whl core/unpacked
chmod +x core/unpacked/deltachat_rpc_server/deltachat-rpc-server
cargo build --features lab-roots,stream-preview --example deltachat_lab
python3 tools/deltachat_lab.py \
    --core core/unpacked/deltachat_rpc_server/deltachat-rpc-server \
    --data lab-profiles --runs 3
```

The first start creates two profiles on the server given by `--server`
(default `nine.testrun.org`) and keeps them in `--data`, with their keys and
passwords: do not commit that directory. Keep the number of runs small, it is
someone else's server.

The tests of the entry need no internet:

```sh
cargo test --features lab-roots,stream-preview --test stream
```
