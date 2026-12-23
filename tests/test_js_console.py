#!/usr/bin/env python3
"""
The console keeps its alerts in IndexedDB. Two things can change one alert at the same moment: the lookups that
follow a new alert, and a second name of the same certificate. Both changes have to stay.

Runs the storage helpers of demo/app.js in Node.js against a small stand-in for IndexedDB, whose read-write
transactions run one after the other as in a browser. Skipped when ``node`` is missing.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")

STAND_IN = """
const tables = { alerts: new Map() }; let line = Promise.resolve();
const copy = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const later = () => new Promise((r) => setImmediate(r));
const indexedDB = { open() {
  const req = {};
  setImmediate(() => { req.result = { transaction }; req.onsuccess(); });
  return req;
} };
function transaction(name) {
  const t = {}, todo = [], m = tables[name];
  const ask = (work) => {
    const req = {};
    todo.push(async () => { await later(); req.result = work(); if (req.onsuccess) req.onsuccess(); });
    return req;
  };
  t.objectStore = () => ({
    get: (k) => ask(() => copy(m.get(k))),
    put: (v) => ask(() => { m.set(v.alert_id, copy(v)); return v.alert_id; }),
    getAll: () => ask(() => [...m.values()].map(copy)),
  });
  line = line.then(async () => { while (todo.length) await todo.shift()(); t.oncomplete(); });
  return t;
}
"""

RUN = """
(async () => {
  await dbPut("alerts", { alert_id: "A", evidence: {} });
  await Promise.all([
    dbChange("alerts", "A", (d) => { d.occurrences = 2; }),
    dbChange("alerts", "A", (d) => { d.evidence.registrar = "Example Registrar"; }),
  ]);
  await dbChange("alerts", "B", (d) => { d.occurrences = 9; });
  console.log(JSON.stringify(await dbAll("alerts")));
})();
"""


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_two_changes_to_one_alert_are_both_kept():
    app = (ROOT / "demo" / "app.js").read_text(encoding="utf-8")
    helpers = re.search(r"  const DB_NAME = [\s\S]*?  const dbChange = [^\n]*\n", app)
    assert helpers, "the storage helpers of the console have moved"
    out = subprocess.run(
        [NODE, "-e", STAND_IN + helpers.group(0) + RUN], capture_output=True, text=True, timeout=30
    )
    assert out.returncode == 0, out.stderr
    kept = {"alert_id": "A", "evidence": {"registrar": "Example Registrar"}, "occurrences": 2}
    assert json.loads(out.stdout) == [kept]


def test_alerts_are_changed_in_one_transaction():
    for name in ("app.js", "features.js"):
        code = (ROOT / "demo" / name).read_text(encoding="utf-8")
        writes = re.findall(r"(?:dbPut|db\.put)\(\"alerts\", (\w+)\)", code)
        assert (
            set(writes) <= {"a"} and len(writes) <= 1
        ), f"{name} writes an alert back whole: {writes}"
