// Raw request outcomes own latency/SLO interpretation. No server stage timings
// are added together or substituted for an end-to-end observation.
export function quantiles(values) {
  const sorted = values.toSorted((a, b) => a - b);
  const q = (p) =>
    sorted.length ? sorted[Math.ceil(sorted.length * p) - 1] / 1e6 : null;
  return {
    samples: sorted.length,
    p50_ms: q(0.5),
    p95_ms: q(0.95),
    p99_ms: q(0.99),
    p99_tail_samples: Math.floor(sorted.length * 0.01),
  };
}
const slo = {
  value: [40, 100],
  exact_dense: [40, 100],
  ann: [40, 100],
  vector_mixed: [40, 100],
  relation: [150, 300],
  value_patch: [150, 300],
  relation_patch: [150, 300],
  read: [40, 100],
  text: [40, 100],
  mixed: [40, 100],
  join1: [80, 150],
  join2: [150, 300],
};
export function summarize(samples, planned, plannedFamilies = null) {
  const measured = samples.filter((s) => s.measured),
    groups = {};
  for (const family of new Set([
    ...Object.keys(plannedFamilies ?? {}),
    ...measured.map((s) => s.family ?? s.kind),
  ])) {
    const group = measured.filter((s) => (s.family ?? s.kind) === family),
      ok = group.filter((s) => s.success && s.submitted_ns && s.completed_ns),
      thresholds =
        plannedFamilies === null && !group[0]?.family && family === "value"
          ? [150, 300]
          : slo[family];
    const denominator = plannedFamilies?.[family] ?? group.length;
    const scheduled = ok.map((s) => s.completed_ns - s.due_ns),
      api = ok.map((s) => s.completed_ns - s.submitted_ns);
    groups[family] = {
      planned: denominator,
      recorded: group.length,
      submitted: group.filter((s) => s.submitted_ns).length,
      success: ok.length,
      failed: group.filter((s) => s.completed_ns && !s.success).length,
      not_submitted: denominator - group.filter((s) => s.submitted_ns).length,
      missing_records: Math.max(0, denominator - group.length),
      unknown: group.filter((s) => s.outcome_unknown).length,
      resolved_applied: group.filter((s) => s.resolution === "applied").length,
      resolved_rejected: group.filter((s) => s.resolution === "rejected")
        .length,
      unresolved: group.filter(
        (s) =>
          s.outcome_unknown && !["applied", "rejected"].includes(s.resolution),
      ).length,
      pending: group.filter((s) => !s.completed_ns).length,
      wire_pending: group.filter((s) => s.submitted_ns && !s.closed_ns).length,
      observation: quantiles(api),
      scheduled: quantiles(scheduled),
      submission_lag: quantiles(
        group
          .filter((s) => s.submitted_ns)
          .map((s) => s.submitted_ns - s.due_ns),
      ),
      after_completion_cleanup: quantiles(
        group
          .filter((s) => s.closed_ns && s.completed_ns)
          .map((s) => s.closed_ns - s.completed_ns),
      ),
      thresholds: thresholds
        ? thresholds.map((ms, i) => ({
            target_percentile: i === 0 ? 95 : 99,
            threshold_ms: ms,
            within: scheduled.filter((ns) => ns <= ms * 1e6).length,
            total: denominator,
            pass:
              denominator > 0 &&
              scheduled.filter((ns) => ns <= ms * 1e6).length >=
                Math.ceil(denominator * (i === 0 ? 0.95 : 0.99)),
            passing_fraction: denominator
              ? scheduled.filter((ns) => ns <= ms * 1e6).length / denominator
              : null,
          }))
        : [],
      errors: group
        .filter((s) => !s.success)
        .map((s) => ({
          ordinal: s.ordinal,
          status: s.status,
          code: s.code,
          failure: s.failure,
          outcome_unknown: s.outcome_unknown,
          resolution: s.resolution ?? "none",
          resolved_version: s.resolved_version ?? null,
          resolution_failure: s.resolution_failure ?? null,
        })),
    };
  }
  const seeds = samples.filter((s) => s.kind === "seed");
  const first = seeds
    .filter((s) => s.submitted_ns > 0)
    .reduce(
      (v, s) => (v === null ? s.submitted_ns : Math.min(v, s.submitted_ns)),
      null,
    );
  const durable = seeds
    .filter((s) => s.success && s.completed_ns)
    .reduce((v, s) => Math.max(v, s.completed_ns), 0);
  const visible = samples.find(
    (s) => s.kind === "barrier" && s.ordinal === 0 && s.success,
  );
  return {
    initial_load: {
      recorded: seeds.length,
      applied: seeds.filter((s) => s.success).length,
      first_submit_ns: first,
      last_observed_durable_ns: durable || null,
      search_visible_ns: visible?.completed_ns ?? null,
      durable_observation_ms:
        first !== null && durable ? (durable - first) / 1e6 : null,
      search_visible_ms:
        first !== null && visible ? (visible.completed_ns - first) / 1e6 : null,
      checkpoint_debt_ms: null,
      scope:
        "SDK first submission through authoritative result observation and fresh search; receipt/observation is not an internal commit timestamp",
    },
    planned,
    issued_records: measured.length,
    submitted: measured.filter((s) => s.submitted_ns).length,
    omitted: planned - measured.filter((s) => s.submitted_ns).length,
    groups,
  };
}
