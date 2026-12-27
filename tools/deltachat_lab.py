#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2025-2026 Yurii Arkhanhelskyi
"""Runs the real Delta Chat core through a filtered network, with and without
SeyLock. See DELTACHAT_LAB.md.

    pip download --no-deps deltachat-rpc-server==2.73.0   # or any install
    tools/deltachat_lab.py --core path/to/deltachat-rpc-server \
        --data lab-profiles --runs 5 --filters open,name,address,june,later-name

The first start creates two empty profiles on the chatmail server given by
--server and keeps them in --data; later starts reuse them. Standard library
only.
"""

import argparse
import json
import os
import queue
import statistics
import subprocess
import sys
import threading
import time


class Core:
    """The Delta Chat core over its JSON-RPC interface."""

    def __init__(self, binary, data):
        env = dict(os.environ, DC_ACCOUNTS_PATH=data, RUST_LOG="error")
        self.p = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=env, text=True)
        self.lock, self.next, self.waiting = threading.Lock(), 0, {}
        self.events = queue.Queue()
        self.log = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._events, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            m = json.loads(line)
            q = self.waiting.pop(m.get("id"), None)
            if q:
                q.put(m)

    def call(self, method, *params, timeout=120):
        with self.lock:
            self.next += 1
            i, q = self.next, queue.Queue()
            self.waiting[i] = q
            self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method,
                                           "params": list(params)}) + "\n")
            self.p.stdin.flush()
        m = q.get(timeout=timeout)
        if "error" in m:
            raise RuntimeError(f"{method}: {m['error']}")
        return m["result"]

    def _events(self):
        while True:
            try:
                e = self.call("get_next_event", timeout=None)
            except Exception:
                return
            kind = e["event"]["kind"]
            if kind in ("Info", "Warning", "Error", "SmtpConnected", "ImapConnected"):
                self.log.append((time.time(), e["contextId"], kind, str(e["event"].get("msg", ""))))
            self.events.put((time.monotonic(), e["contextId"], e["event"]))

    def close(self):
        self.p.stdin.close()
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()


class Lab:
    def __init__(self, binary, server):
        self.p = subprocess.Popen([binary, server], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)
        self.network = json.loads(self.p.stdout.readline())["network"]

    def __call__(self, command):
        self.p.stdin.write(command + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())


def profiles(core, server):
    """Two contacts who can already write to each other."""
    ids = core.call("get_all_account_ids")
    if len(ids) == 2:
        return ids
    if ids:
        sys.exit("--data holds something else; give an empty directory")
    for name in ("Lab A", "Lab B"):
        a = core.call("add_account")
        core.call("set_config", a, "displayname", name)
        core.call("set_config", a, "bot", "1")
        core.call("add_transport_from_qr", a, f"dcaccount:{server}")
        ids.append(a)
    a, b = ids
    core.call("start_io", a)
    core.call("start_io", b)
    core.call("secure_join", a, core.call("get_chat_securejoin_qr_code", b, None))
    deadline = time.monotonic() + 90
    while True:
        _, ctx, e = core.events.get(timeout=max(1, deadline - time.monotonic()))
        if ctx == a and e["kind"] == "SecurejoinJoinerProgress" and e["progress"] == 1000:
            break
    time.sleep(3)
    core.call("stop_io", a)
    core.call("stop_io", b)
    return ids


def chat_with_peer(core, account):
    for c in core.call("get_chatlist_entries", account, None, None, None):
        info = core.call("get_basic_chat_info", account, c)
        if info["name"].startswith("Lab"):
            return c
    sys.exit("no chat between the two profiles")


def network(core, account, url):
    core.call("stop_io", account)
    core.call("set_config", account, "proxy_url", url)
    core.call("set_config", account, "proxy_enabled", "1" if url else "0")


def exchange(core, a, b, chat_a, chat_b, tag, begin, limit):
    """One message each way; seconds from `begin` until each arrived."""
    core.call("misc_send_text_message", a, chat_a, "to B " + tag)
    core.call("misc_send_text_message", b, chat_b, "to A " + tag)
    got = {}
    while len(got) < 2 and (left := begin + limit - time.monotonic()) > 0:
        try:
            at, ctx, e = core.events.get(timeout=left)
        except queue.Empty:
            break
        if e["kind"] == "IncomingMsg":
            if core.call("get_message", ctx, e["msgId"])["text"].endswith(tag):
                got["sent" if ctx == b else "received"] = at - begin
    return got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--core", required=True)
    ap.add_argument("--lab", default="target/debug/examples/deltachat_lab")
    ap.add_argument("--server", default="nine.testrun.org")
    ap.add_argument("--data", required=True)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--limit", type=float, default=30, help="seconds before a run counts as failed")
    ap.add_argument("--filters", default="open,name,address,june,later-name")
    ap.add_argument("--modes", default="without,with")
    ap.add_argument("--json")
    ap.add_argument("--log", help="write the core's log of side A here")
    args = ap.parse_args()

    core, lab = Core(args.core, args.data), Lab(args.lab, args.server)
    print("core", core.call("get_system_info")["deltachat_core_version"], flush=True)
    a, b = profiles(core, args.server)
    chat_a, chat_b = chat_with_peer(core, a), chat_with_peer(core, b)
    results = []
    # B is outside the filtered network and stays online throughout.
    network(core, b, "")
    core.call("start_io", b)
    try:
        for name in args.filters.split(","):
            for mode in args.modes.split(","):
                for run in range(args.runs):
                    # A cold start: the application has just been opened.
                    network(core, a, "")
                    later = name.startswith("later-")
                    lab("filter " + ("open" if later else name))
                    url = lab("fresh")["seylock"] if mode == "with" else lab.network
                    if mode == "without":
                        lab("none")
                    network(core, a, url)
                    tag = f"{name}/{mode}/{run}/{time.time():.0f}"
                    begin = time.monotonic()
                    core.call("start_io", a)
                    if later:
                        # Both sides talk normally, then the filter comes on.
                        before = exchange(core, a, b, chat_a, chat_b, tag + "/before",
                                          begin, args.limit)
                        if len(before) < 2:
                            print(name, mode, run, "no connection before the filter", before)
                            continue
                        begin = time.monotonic()
                        lab("filter " + name[len("later-"):])
                    got = exchange(core, a, b, chat_a, chat_b, tag, begin, args.limit)
                    stats = lab("stats")
                    results.append(dict(filter=name, mode=mode, run=run, **got, stats=stats))
                    print(name, mode, run, {k: round(v, 2) for k, v in got.items()},
                          json.dumps(stats), flush=True)
    finally:
        network(core, a, "")
        core.call("stop_io", b)
        if args.log:
            with open(args.log, "w") as f:
                f.writelines(f"{t:.2f} {c} {k} {m}\n" for t, c, k, m in core.log)
        core.close()
        lab.p.stdin.close()
    if args.json:
        with open(args.json, "w") as f:
            json.dump(results, f, indent=1)
    print("\n| Filter | SeyLock | Both ways | Sent, median s | Received, median s |")
    print("|---|---|---:|---:|---:|")
    for name in args.filters.split(","):
        for mode in args.modes.split(","):
            rows = [r for r in results if r["filter"] == name and r["mode"] == mode]
            ok = sum("sent" in r and "received" in r for r in rows)
            med = lambda k: (f"{statistics.median(v):.1f}"
                             if (v := [r[k] for r in rows if k in r]) else "never")
            print(f"| {name} | {mode} | {ok}/{len(rows)} | {med('sent')} | {med('received')} |")


if __name__ == "__main__":
    main()
