// Fused S0-SEED Engine: <100 KB Seed + Airgap WAF 2.0 + Zero-App OS — ZERO node: imports.

import { sha256Hex, canonicalJson } from "./receipt.mjs";
import { WARDEN_PACK_BYTES } from "./warden.mjs";

export const S0_VOICE_CARTRIDGE_BYTES = 53248; // 53 KB sanoTTS cartridge
export const SEED_RUNTIME_BUDGET_BYTES = 14000;
export const SEED_MAX_TOTAL_BYTES = 102400; // hard 100 KB cap
export const MAX_SKILL_BYTES = 2048;        // every distilled S0 skill <= 2 KB

const SENSITIVE_IOS_PATTERNS = [
  /erase all content/i,
  /delete account/i,
  /reset all settings/i,
  /transfer funds|send money|wire transfer/i,
  /rm\s+-rf/i,
  /curl\s+.*-d\s+@/i,
];

export function distillSkill({ name, trigger, kind = "command", appBundle = null, steps = [], author = "s2-distill" }) {
  if (!name || !trigger || !Array.isArray(steps) || steps.length === 0) {
    return { ok: false, error: "INVALID_SKILL_SPEC" };
  }
  const cleanSteps = steps.map((s) =>
    typeof s === "string"
      ? { action: "exec", target: s }
      : { action: String(s.action || "press"), target: String(s.target || ""), postcondition: s.postcondition ? String(s.postcondition) : undefined }
  );
  const body = { name: String(name), trigger: String(trigger).toLowerCase().trim(), kind, appBundle, steps: cleanSteps, author };
  const serialized = canonicalJson(body);
  const bytes = new TextEncoder().encode(serialized).length;
  if (bytes > MAX_SKILL_BYTES) {
    return { ok: false, error: `SKILL_EXCEEDS_2KB_CAP (${bytes} B > ${MAX_SKILL_BYTES} B)`, bytes };
  }
  const sha256 = sha256Hex(serialized);
  return { ok: true, skill: { id: `sk_${sha256.slice(0, 10)}`, ...body, bytes, sha256 } };
}

export function compileZeroAppSkill({ name, trigger, appBundle, snapshotElements = [], targetLabels = [] }) {
  const steps = [{ action: "launch", target: appBundle, postcondition: "app_foreground" }];
  for (const label of targetLabels) {
    const hit = snapshotElements.find((el) =>
      String(el.caption || el.spoken || "").toLowerCase().includes(String(label).toLowerCase())
    );
    steps.push({
      action: "press",
      target: label,
      postcondition: hit ? `matched:${String(hit.caption || hit.spoken).slice(0, 48)}` : "ui_changed",
    });
  }
  return distillSkill({ name, trigger, kind: "zero-app-ios", appBundle, steps, author: "zero-app-compiler" });
}

export function computeSeedBudget(skills = []) {
  const skillsBytes = skills.reduce((acc, s) => acc + (Number(s.bytes) || 0), 0);
  const totalBytes = S0_VOICE_CARTRIDGE_BYTES + WARDEN_PACK_BYTES + SEED_RUNTIME_BUDGET_BYTES + skillsBytes;
  return {
    voiceBytes: S0_VOICE_CARTRIDGE_BYTES,
    wardenBytes: WARDEN_PACK_BYTES,
    runtimeBytes: SEED_RUNTIME_BUDGET_BYTES,
    skillsCount: skills.length,
    skillsBytes,
    totalBytes,
    capBytes: SEED_MAX_TOTAL_BYTES,
    withinCap: totalBytes < SEED_MAX_TOTAL_BYTES,
    headroomBytes: SEED_MAX_TOTAL_BYTES - totalBytes,
  };
}

export function runSeedIntent(intent, { skills, airgap, receipts, runner }) {
  const norm = String(intent || "").toLowerCase().trim();
  const skill = skills.find((s) => norm.includes(s.trigger) || s.trigger === norm);
  if (!skill) {
    return { ok: true, matched: false, escalateToS2: true, llmCalls: 0, reason: "NO_LOCAL_SKILL_MATCH" };
  }
  const executed = [];
  for (const step of skill.steps) {
    const cmdText = skill.kind === "zero-app-ios"
      ? `ios-fleet ${skill.appBundle || "device"} ${step.action} ${step.target}`
      : `${step.action} ${step.target}`;

    // 1. Hard deterministic sensitive iOS boundary check (unsuppressible)
    const sensitiveHit = SENSITIVE_IOS_PATTERNS.find((re) => re.test(cmdText));
    if (sensitiveHit) {
      const rec = receipts.append("airgap.block", { skillId: skill.id, cmdText, reason: "SENSITIVE_BOUNDARY", suppressible: false });
      return { ok: false, matched: true, skillId: skill.id, blocked: true, verdict: "ALERT_UNSUPPRESSIBLE", llmCalls: 0, executed, receiptHash: rec.hash.slice(0, 12) };
    }

    // 2. 17 KB 0-float INT8 Airgap Warden check (tracks h[32] taint across steps!)
    const w = airgap.step(cmdText);
    const rec = receipts.append("airgap.step", { skillId: skill.id, cmdText, verdict: w.verdict, blocked: w.blocked, latencyMs: w.latencyMs });
    if (w.blocked) {
      return { ok: false, matched: true, skillId: skill.id, blocked: true, verdict: w.verdict, llmCalls: 0, executed, receiptHash: rec.hash.slice(0, 12) };
    }

    // 3. Only after Airgap ALLOWS do we invoke the executor
    const out = runner ? runner(step, skill) : { simulated: true, step };
    executed.push({ step, out, receiptHash: rec.hash.slice(0, 12) });
  }
  return {
    ok: true,
    matched: true,
    skillId: skill.id,
    blocked: false,
    verdict: "ALLOW",
    llmCalls: 0,
    executed,
    budget: computeSeedBudget(skills),
  };
}
