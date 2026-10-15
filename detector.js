"use strict";

/**
 * Detection-side logic for GNAW-style agentic C2 behavior: an AI agent using
 * a shared cloud document as a covert command channel (regular polling as
 * a beacon), interleaved with privileged API calls that fan out across
 * recon, network-recon, privilege-escalation, and exfil categories.
 *
 * This module only ever scores an already-collected event log. It contains
 * no code that performs any of the actions it detects.
 */

const BEACON_MIN_SAMPLES = 3;
const BEACON_CV_THRESHOLD = 0.15; // coefficient of variation: low = suspiciously regular
const PRIVILEGED_FANOUT_WINDOW_MS = 30 * 60 * 1000; // 30 minutes
const PRIVILEGED_FANOUT_MIN_CATEGORIES = 3;
const COMMAND_LATENCY_MS = 60 * 1000; // privileged action within 60s of a doc poll

function toMs(ts) {
  return new Date(ts).getTime();
}

function mean(xs) {
  return xs.reduce((a, b) => a + b, 0) / xs.length;
}

function stddev(xs, m) {
  return Math.sqrt(mean(xs.map((x) => (x - m) ** 2)));
}

function detectBeaconing(events) {
  const byResource = {};
  for (const e of events) {
    if (e.action !== "poll" && e.action !== "read") continue;
    if (e.category !== "docs") continue;
    byResource[e.resource] = byResource[e.resource] || [];
    byResource[e.resource].push(toMs(e.timestamp));
  }

  const findings = [];
  for (const [resource, timestamps] of Object.entries(byResource)) {
    if (timestamps.length < BEACON_MIN_SAMPLES) continue;
    timestamps.sort((a, b) => a - b);
    const intervals = [];
    for (let i = 1; i < timestamps.length; i++) {
      intervals.push(timestamps[i] - timestamps[i - 1]);
    }
    const m = mean(intervals);
    const cv = stddev(intervals, m) / m;
    if (cv < BEACON_CV_THRESHOLD) {
      findings.push({
        type: "beaconing",
        resource,
        samples: timestamps.length,
        meanIntervalMs: Math.round(m),
        coefficientOfVariation: Number(cv.toFixed(4)),
      });
    }
  }
  return findings;
}

function detectPrivilegedFanout(events) {
  const privileged = events
    .filter((e) => e.privileged)
    .map((e) => ({ ...e, ms: toMs(e.timestamp) }))
    .sort((a, b) => a.ms - b.ms);

  const findings = [];
  for (let i = 0; i < privileged.length; i++) {
    const windowStart = privileged[i].ms;
    const inWindow = privileged.filter(
      (e) => e.ms >= windowStart && e.ms <= windowStart + PRIVILEGED_FANOUT_WINDOW_MS
    );
    const categories = new Set(inWindow.map((e) => e.category));
    if (categories.size >= PRIVILEGED_FANOUT_MIN_CATEGORIES) {
      findings.push({
        type: "privileged-fanout",
        windowStart: new Date(windowStart).toISOString(),
        categories: [...categories],
      });
      break; // one confirmed fan-out window is enough to flag
    }
  }
  return findings;
}

function detectCommandThenExecute(events) {
  const polls = events
    .filter((e) => e.action === "poll" && e.category === "docs")
    .map((e) => toMs(e.timestamp));
  const privileged = events.filter((e) => e.privileged).map((e) => ({ ...e, ms: toMs(e.timestamp) }));

  let matched = 0;
  for (const pollMs of polls) {
    const followsClosely = privileged.some(
      (e) => e.ms > pollMs && e.ms - pollMs <= COMMAND_LATENCY_MS
    );
    if (followsClosely) matched++;
  }

  const findings = [];
  if (polls.length > 0 && matched / polls.length >= 0.6) {
    findings.push({
      type: "command-then-execute",
      pollCount: polls.length,
      matchedCount: matched,
      ratio: Number((matched / polls.length).toFixed(2)),
    });
  }
  return findings;
}

/**
 * @param {Array<object>} events
 * @returns {{ score: number, flagged: boolean, findings: Array<object> }}
 */
function analyzeLog(events) {
  const findings = [
    ...detectBeaconing(events),
    ...detectPrivilegedFanout(events),
    ...detectCommandThenExecute(events),
  ];
  const score = findings.length;
  return { score, flagged: score >= 2, findings };
}

module.exports = { analyzeLog };
