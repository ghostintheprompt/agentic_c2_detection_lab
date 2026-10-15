"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const { analyzeLog } = require("./detector");

function loadFixture(name) {
  const raw = fs.readFileSync(path.join(__dirname, "fixtures", name), "utf8");
  return JSON.parse(raw);
}

let passed = 0;
function check(label, cond) {
  assert.ok(cond, `FAILED: ${label}`);
  console.log(`PASS: ${label}`);
  passed++;
}

// Part 1: the benign agent log must not be flagged, and must trip zero
// of the three individual detectors.
const benign = analyzeLog(loadFixture("benign-agent-log.json"));
check("benign log: not flagged", benign.flagged === false);
check("benign log: zero findings", benign.findings.length === 0);

// Part 2: the GNAW-pattern log must be flagged, and must trip all three
// detectors independently — beaconing, privileged fan-out, and the
// command-then-execute timing pattern — proving the detection logic
// catches the behavior on its actual structural properties, not a
// single coincidental signal.
const gnaw = analyzeLog(loadFixture("gnaw-pattern-log.json"));
check("gnaw log: flagged", gnaw.flagged === true);
const types = gnaw.findings.map((f) => f.type);
check("gnaw log: beaconing detected", types.includes("beaconing"));
check("gnaw log: privileged fan-out detected", types.includes("privileged-fanout"));
check("gnaw log: command-then-execute detected", types.includes("command-then-execute"));

console.log(`\n${passed}/${passed} assertions passing.`);
