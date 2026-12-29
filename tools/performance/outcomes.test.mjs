import test from "node:test";
import assert from "node:assert/strict";
import { summarize } from "./outcomes.mjs";
test("failed, omitted and unknown requests remain in threshold denominators", () => {
  const base = {
    kind: "read",
    measured: true,
    due_ns: 1,
    started_ns: 1,
    submitted_ns: 1,
    completed_ns: 10000001,
    closed_ns: 10000002,
    success: true,
  };
  const summary = summarize(
    [
      base,
      { ...base, success: false, outcome_unknown: true },
      {
        ...base,
        submitted_ns: 0,
        completed_ns: 0,
        closed_ns: 0,
        success: false,
      },
    ],
    4,
  );
  assert.equal(summary.submitted, 2);
  assert.equal(summary.omitted, 2);
  assert.equal(summary.groups.read.thresholds[0].passing_fraction, 1 / 3);
  assert.equal(summary.groups.read.unknown, 1);
  assert.equal(summary.groups.read.wire_pending, 0);
});

test("value query and value mutation use their distinct targets; reobservation preserves original failure", () => {
  const base = {
    ordinal: 0,
    measured: true,
    due_ns: 1,
    submitted_ns: 1,
    completed_ns: 80000001,
    closed_ns: 80000002,
    success: true,
  };
  const q = summarize([{ ...base, family: "value", kind: "scenario" }], 1);
  const m = summarize([{ ...base, kind: "value" }], 1);
  assert.equal(q.groups.value.thresholds[0].threshold_ms, 40);
  assert.equal(q.groups.value.thresholds[0].within, 0);
  assert.equal(m.groups.value.thresholds[0].threshold_ms, 150);
  assert.equal(summarize([], 1, { value: 1 }).groups.value.thresholds[0].threshold_ms, 40);
  const r = summarize(
    [
      {
        ...base,
        kind: "value",
        success: false,
        outcome_unknown: true,
        resolution: "applied",
        resolved_version: 12,
      },
    ],
    1,
  ).groups.value;
  assert.equal(r.failed, 1);
  assert.equal(r.success, 0);
  assert.equal(r.resolved_applied, 1);
  assert.equal(r.unresolved, 0);
  assert.equal(r.thresholds[0].within, 0);
});
