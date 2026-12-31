/**
 * @module engines/router-engine
 * Cognitive Model Router (krusch-cascade-router) for KruschStack.
 * Provides sub-millisecond (<25µs) L1 heuristic task classification across
 * L1_FAST_LOCAL, L2_SWE_MOE, L2_5_BURST_120B, and L3_FRONTIER_REFEREE,
 * plus unified stack health telemetry. Enforces INV-STACK-04 (sanitized localhost defaults).
 */

import { okEnvelope } from '../db/sqlite.js';

export const VERSION = '1.3.3';

export const THREE_CHAIR_MODELS = Object.freeze({
  first_chair: 'vllm-d3:q4_k_m',
  second_chair: 'qwen4-35b-a3b:arete-wave82',
  third_chair: 'gemma4:e2b'
});

const TIER_CATALOG = {
  L1_FAST_LOCAL: {
    tier: 'L1_FAST_LOCAL',
    model: 'gemma4:e2b',
    chair: '3rd-chair',
    provider: 'ollama-local',
    max_context: 16384,
    cost_tier: 'free-local'
  },
  L2_SWE_MOE: {
    tier: 'L2_SWE_MOE',
    model: 'qwen4-35b-a3b:arete-wave82',
    classifier_model: 'vllm-d3:q4_k_m',
    chair: '2nd-chair',
    provider: 'ollama-local',
    max_context: 32768,
    cost_tier: 'free-local'
  },
  L2_LOCAL_REASONING: {
    tier: 'L2_LOCAL_REASONING',
    model: 'qwen4-35b-a3b:arete-wave82',
    system_one_model: 'vllm-d3:q4_k_m',
    chair: '2nd-chair',
    provider: 'ollama-local',
    max_context: 32768,
    cost_tier: 'free-local'
  },
  L2_5_BURST_120B: {
    tier: 'L2_5_BURST_120B',
    model: 'gpt-oss:120b',
    provider: 'ollama-burst',
    max_context: 131072,
    cost_tier: 'burst-gpu'
  },
  L3_FRONTIER_REFEREE: {
    tier: 'L3_FRONTIER_REFEREE',
    model: 'gemini-4-argon',
    provider: 'frontier-api',
    max_context: 1048576,
    cost_tier: 'frontier'
  }
};

const SYSTEM_ONE_TIERS = Object.freeze([
  'L1_FAST_LOCAL',
  'L2_SWE_MOE',
  'L2_5_BURST_120B',
  'L3_FRONTIER_REFEREE'
]);
const VALID_SYSTEM_ONE_TIERS = new Set(SYSTEM_ONE_TIERS);

const STACK_PILLARS = Object.freeze([
  'context',
  'git',
  'fs',
  'harness',
  'frontend',
  'workspace',
  'router'
]);
const VALID_STACK_PILLARS = new Set(STACK_PILLARS);

const SYSTEM_ONE_STACK_QUESTIONS = Object.freeze({
  tier: Object.freeze({
    type: 'choice',
    instructions: 'Select the optimal KruschStack compute tier required to handle this task.',
    criteria: Object.freeze({
      L1_FAST_LOCAL: 'Lightweight, bounded, or fast local lookup/formatting query (gemma4:e2b 3rd-chair)',
      L2_SWE_MOE: 'Multi-step software engineering, code synthesis, AST refactoring, debugging, or SQL migration (qwen4-35b-a3b 2nd-chair)',
      L2_5_BURST_120B: 'Large-scale multi-module architecture, 100K+ long-context synthesis, or heavy swarm planning (gpt-oss:120b burst)',
      L3_FRONTIER_REFEREE: 'High-stakes security audit, formal verification, CSO/STRIDE/OWASP review, or cross-family referee compliance (gemini-4-argon)'
    })
  }),
  primary_pillar: Object.freeze({
    type: 'choice',
    instructions: 'Which KruschStack MCP tool pillar is the primary domain required for this request?',
    criteria: Object.freeze({
      context: 'Working memory, project invariants, decisions, lessons, nudges, or context retrieval',
      git: 'Git repository DAG, AST symbols, dependency blast-radius graphs, or semantic code search',
      fs: 'OS filesystem locate/search, systemd/fstab/env configs, or page-anchored file reading',
      harness: 'Staged 2-phase commit (2PC) code execution, task diffs, apply/reject, or mutation verification',
      frontend: 'UI design rules, canonical HTML/SVG templates, color palettes, CSS-to-Tailwind, or responsive breakpoints',
      workspace: 'Workspace steering, Google Drive RAG, or .md/.gdoc/.gsheet/.slides document management',
      router: 'Cascade model routing, tier classification, or unified KruschStack health/telemetry status'
    })
  }),
  needs_write_harness: Object.freeze({
    type: 'noul',
    instructions: 'Does this request require mutating files, staging code edits, applying diffs, or running write operations through the 2PC coding harness?'
  }),
  needs_cloud_escalation: Object.freeze({
    type: 'noul',
    instructions: 'Does this request require escalating beyond local/burst GPUs to a frontier cloud referee due to high-stakes security, compliance, or formal verification?'
  })
});

const L3_RE = /\b(referee|security\s+audit|cso|stride|owasp|formal\s+verification|compliance|zero-finding|cross-family|constitutional)\b/i;
const L2_5_RE = /\b(120b|burst|deep\s+architecture|multi-agent\s+swarm|spec-first\s+refactor|large-scale|100k\s+context|theorem|physics)\b/i;
const L2_REASONING_RE = /\b(inkling|vllm-d3|system[- ]?1|systemone|first[- ]chair|root\s+cause|deliberat|hypothesis|sre\s+triage)\b/i;
const L2_RE = /\b(refactor|implement|bug|fix|unit\s+test|migration|sql|schema|ast|endpoint|component|engine|docker|diff)\b/i;

const WRITE_INTENT_RE = /\b(refactor|implement|fix|write|edit|patch|mutate|apply[_\s-]?diff|stage\s+edit|krusch_run|create\s+file|update\s+file|migration)\b/i;

const PILLAR_LEXICAL_RULES = Object.freeze([
  {
    pillar: 'harness',
    re: /\b(harness|2pc|two-phase\s+commit|stage\s+edit|apply[_\s-]?diff|unified[_\s-]?diff|krusch_run|krusch_diff|rollback|abort\s+task)\b/gi
  },
  {
    pillar: 'git',
    re: /\b(git|ast|symbol|dependency\s+graph|blast\s+radius|commit|branch|repo|blob|semantic\s+search|read[_\s-]?tree)\b/gi
  },
  {
    pillar: 'fs',
    re: /\b(filesystem|\bfs\b|systemd|fstab|locate|page[_\s-]?tree|read[_\s-]?page|remember[_\s-]?on[_\s-]?page|\.env|disk|directory)\b/gi
  },
  {
    pillar: 'frontend',
    re: /\b(frontend|tailwind|css|color\s+palette|canonical\s+template|breakpoint|responsive|html|svg|design\s+rule)\b/gi
  },
  {
    pillar: 'workspace',
    re: /\b(drive|gdoc|gsheet|slides|steering|workspace\s+status|google\s+docs)\b/gi
  },
  {
    pillar: 'context',
    re: /\b(context|memory|invariant|nudge|remember|revise|lesson|blocker|lineage)\b/gi
  },
  {
    pillar: 'router',
    re: /\b(route|router|cascade|tier|chair|stack\s+status|telemetry|system[- ]?1|systemone)\b/gi
  }
]);

function normalizeSystemOneUrl(rawUrl) {
  const first =
    String(rawUrl || '')
      .split(',')
      .map((s) => s.trim())
      .find(Boolean) || 'http://127.0.0.1:18080';
  const base =
    first
      .replace(/\/+$/, '')
      .replace(/\/v1\/chat\/completions\/?$/i, '')
      .replace(/\/+$/, '') || 'http://127.0.0.1:18080';
  return base.endsWith('/v1/systemone') ? base : `${base}/v1/systemone`;
}

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isFiniteUnitProbability(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1;
}

function extractValidatedSystemOneChoice(answers, key, allowedSet) {
  if (!Object.hasOwn(answers, key)) return null;
  const rawAns = answers[key];
  if (!isPlainObject(rawAns)) return null;
  if (!Object.hasOwn(rawAns, 'choice') || typeof rawAns.choice !== 'string') return null;

  const choice = rawAns.choice;
  if (!allowedSet.has(choice)) return null;

  if (Object.hasOwn(rawAns, 'confidence') && rawAns.confidence !== undefined) {
    if (!isFiniteUnitProbability(rawAns.confidence)) return null;
  }

  if (Object.hasOwn(rawAns, 'probabilities') && rawAns.probabilities !== undefined) {
    const probs = rawAns.probabilities;
    if (!isPlainObject(probs) || !Object.hasOwn(probs, choice)) return null;
    const cleanProbs = {};
    const rawProbs = {};
    for (const k of Object.keys(probs)) {
      if (!Object.hasOwn(probs, k) || !isFiniteUnitProbability(probs[k])) {
        return null;
      }
      if (allowedSet.has(k)) {
        rawProbs[k] = probs[k];
        cleanProbs[k] = Number(probs[k].toFixed(4));
      }
    }
    return {
      choice,
      probability: Number(probs[choice].toFixed(4)),
      rawProbability: probs[choice],
      probabilities: cleanProbs,
      rawProbabilities: rawProbs
    };
  }

  if (Object.hasOwn(rawAns, 'confidence') && isFiniteUnitProbability(rawAns.confidence)) {
    const p = Number(rawAns.confidence.toFixed(4));
    return {
      choice,
      probability: p,
      rawProbability: rawAns.confidence,
      probabilities: { [choice]: p },
      rawProbabilities: { [choice]: rawAns.confidence }
    };
  }

  return null;
}

function inferLexicalPillarHints(prompt = '') {
  const text = String(prompt || '');
  const scored = [];
  for (const rule of PILLAR_LEXICAL_RULES) {
    const matches = text.match(rule.re);
    if (matches && matches.length > 0) {
      scored.push({ pillar: rule.pillar, count: matches.length });
    }
  }
  scored.sort((a, b) => b.count - a.count);

  const needsWriteHarnessProb = WRITE_INTENT_RE.test(text) ? 0.85 : 0.08;
  const needsCloudEscalationProb = L3_RE.test(text) ? 0.90 : 0.05;

  const primaryPillar =
    scored.length > 0
      ? scored[0].pillar
      : L2_RE.test(text)
        ? 'git'
        : 'context';

  const recommended = [primaryPillar];
  for (let i = 1; i < scored.length; i++) {
    if (!recommended.includes(scored[i].pillar)) {
      recommended.push(scored[i].pillar);
    }
  }
  if (needsWriteHarnessProb >= 0.60 && !recommended.includes('harness')) {
    recommended.push('harness');
  }

  return {
    primaryPillar,
    recommendedPillars: recommended,
    needsWriteHarnessProb,
    needsCloudEscalationProb
  };
}

/**
 * Execute a single prefill-only System-1 (`POST /v1/systemone`) classification for KruschStack
 * compute tier + MCP tool-pack pillar gating, returning `null` when offline or invalid so
 * callers can fall back deterministically.
 *
 * @param {object} [params]
 * @param {string} [params.prompt='']
 * @param {string} [params.endpoint]
 * @param {string} [params.model]
 * @param {number} [params.timeoutMs=8000]
 * @param {Function} [params.fetchImpl=globalThis.fetch]
 * @returns {Promise<null | {
 *   tier: string,
 *   tierConfidence: number,
 *   primaryPillar: string,
 *   pillarConfidence: number,
 *   recommendedPillars: string[],
 *   needsWriteHarnessProb: number,
 *   needsCloudEscalationProb: number,
 *   classifierModel: string,
 *   systemOneEndpoint: string
 * }>}
 */
export async function classifyTaskAndPillarsSystemOne({
  prompt = '',
  endpoint,
  model,
  timeoutMs = 8000,
  fetchImpl = globalThis.fetch
} = {}) {
  const cleanPrompt = String(prompt || '').trim();
  if (!cleanPrompt || typeof fetchImpl !== 'function') {
    return null;
  }

  const resolvedEndpoint =
    endpoint ||
    process.env.SYSTEM_ONE_URL ||
    process.env.LLAMA_FIRST_CHAIR_URL ||
    'http://127.0.0.1:18080';
  const systemOneUrl = normalizeSystemOneUrl(resolvedEndpoint);
  const resolvedModel =
    (typeof model === 'string' && model.trim()) ||
    process.env.SYSTEM_ONE_MODEL ||
    THREE_CHAIR_MODELS.first_chair;

  const effectiveTimeout =
    typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : 8000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), effectiveTimeout);
  let data;
  try {
    const res = await fetchImpl(systemOneUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        model: resolvedModel,
        state: cleanPrompt,
        questions: SYSTEM_ONE_STACK_QUESTIONS
      })
    });
    if (!res || !res.ok) {
      return null;
    }
    data = await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }

  if (!isPlainObject(data) || !Object.hasOwn(data, 'answers') || !isPlainObject(data.answers)) {
    return null;
  }

  const answers = data.answers;
  const tierParsed = extractValidatedSystemOneChoice(answers, 'tier', VALID_SYSTEM_ONE_TIERS);
  const pillarParsed = extractValidatedSystemOneChoice(answers, 'primary_pillar', VALID_STACK_PILLARS);
  if (!tierParsed || !pillarParsed) {
    return null;
  }

  if (
    !Object.hasOwn(answers, 'needs_write_harness') ||
    !isPlainObject(answers.needs_write_harness) ||
    !Object.hasOwn(answers.needs_write_harness, 'noul') ||
    !isFiniteUnitProbability(answers.needs_write_harness.noul)
  ) {
    return null;
  }

  if (
    !Object.hasOwn(answers, 'needs_cloud_escalation') ||
    !isPlainObject(answers.needs_cloud_escalation) ||
    !Object.hasOwn(answers.needs_cloud_escalation, 'noul') ||
    !isFiniteUnitProbability(answers.needs_cloud_escalation.noul)
  ) {
    return null;
  }

  const rawWriteHarnessProb = answers.needs_write_harness.noul;
  const rawCloudEscalationProb = answers.needs_cloud_escalation.noul;
  const needsWriteHarnessProb = Number(rawWriteHarnessProb.toFixed(4));
  const needsCloudEscalationProb = Number(rawCloudEscalationProb.toFixed(4));

  let selectedTier = tierParsed.choice;
  let promotedBy = null;
  if (rawCloudEscalationProb >= 0.80) {
    if (selectedTier !== 'L3_FRONTIER_REFEREE') {
      promotedBy = 'needs_cloud_escalation';
    }
    selectedTier = 'L3_FRONTIER_REFEREE';
  } else if (rawWriteHarnessProb >= 0.75 && selectedTier === 'L1_FAST_LOCAL') {
    promotedBy = 'needs_write_harness';
    selectedTier = 'L2_SWE_MOE';
  }

  const primaryPillar = pillarParsed.choice;
  const secondaryPillars = Object.entries(pillarParsed.rawProbabilities || pillarParsed.probabilities)
    .filter(([pillar, prob]) => pillar !== primaryPillar && prob >= 0.20)
    .sort((a, b) => b[1] - a[1])
    .map(([pillar]) => pillar);

  const recommendedPillars = [primaryPillar, ...secondaryPillars];
  if (rawWriteHarnessProb >= 0.60 && !recommendedPillars.includes('harness')) {
    recommendedPillars.push('harness');
  }

  return {
    tier: selectedTier,
    tierConfidence: promotedBy === 'needs_cloud_escalation'
      ? needsCloudEscalationProb
      : promotedBy === 'needs_write_harness'
        ? needsWriteHarnessProb
        : tierParsed.probability,
    classifierTierChoice: tierParsed.choice,
    classifierTierConfidence: tierParsed.probability,
    tierPromoted: Boolean(promotedBy),
    ...(promotedBy ? { tierPromotedBy: promotedBy } : {}),
    primaryPillar,
    pillarConfidence: pillarParsed.probability,
    recommendedPillars,
    needsWriteHarnessProb,
    needsCloudEscalationProb,
    classifierModel:
      typeof data.model === 'string' && data.model.trim() ? data.model.trim() : resolvedModel,
    systemOneEndpoint: systemOneUrl
  };
}

/**
 * Create the Cognitive Model Router engine.
 * @param {object} [options]
 * @param {object} [options.config]
 */
export function createRouterEngine({ config = {} } = {}) {
  const ollamaHost =
    config.ollamaHost ||
    process.env.OLLAMA_HOST ||
    'http://127.0.0.1:11434';
  const burstHost =
    config.burstHost ||
    process.env.OLLAMA_BURST_HOST ||
    'http://127.0.0.1:11435';
  const systemOneHost =
    config.systemOneHost ||
    process.env.SYSTEM_ONE_URL ||
    process.env.LLAMA_FIRST_CHAIR_URL ||
    'http://127.0.0.1:18080';

  let totalRouted = 0;
  let totalLatencyUs = 0;
  let systemOneRouted = 0;

  /**
   * Classify a prompt/task in <25µs into L1_FAST_LOCAL, L2_SWE_MOE, L2_5_BURST_120B, or L3_FRONTIER_REFEREE.
   * @param {object} [params]
   * @param {string} [params.prompt='']
   * @param {string} [params.task_type]
   * @param {string} [params.budget_tier='auto']
   */
  function routeTask({ prompt = '', task_type, budget_tier = 'auto' } = {}) {
    const startNs = process.hrtime.bigint();

    const text = String(prompt || '');
    const explicitType = String(task_type || '').toLowerCase();
    const budget = String(budget_tier || 'auto').toLowerCase();

    let selectedKey = 'L1_FAST_LOCAL';
    let reason = 'Fast local L1 heuristic match for lightweight or bounded query';
    let confidence = 0.92;

    if (budget === 'local_only' || budget === 'l1') {
      selectedKey = 'L1_FAST_LOCAL';
      reason = 'Strict L1 fast local budget constraint';
      confidence = 0.99;
    } else if (budget === 'frontier' || budget === 'l3' || explicitType === 'referee' || explicitType === 'security_audit') {
      selectedKey = 'L3_FRONTIER_REFEREE';
      reason = 'Explicit frontier/referee tier or security audit escalation';
      confidence = 0.98;
    } else if (budget === 'burst' || budget === 'l2.5' || budget === 'l2_5' || explicitType === 'architecture') {
      selectedKey = 'L2_5_BURST_120B';
      reason = 'High-complexity burst tier requested for deep architectural synthesis';
      confidence = 0.95;
    } else if (budget === 'first_chair' || budget === 'l2_reasoning' || explicitType === 'reasoning') {
      selectedKey = 'L2_LOCAL_REASONING';
      reason = '1st-Chair local reasoning specialist requested';
      confidence = 0.96;
    } else if (L3_RE.test(text)) {
      selectedKey = 'L3_FRONTIER_REFEREE';
      reason = 'Detected high-stakes referee/security/compliance signal in prompt';
      confidence = 0.94;
    } else if (L2_5_RE.test(text) || text.length > 4000) {
      selectedKey = 'L2_5_BURST_120B';
      reason = 'Detected deep architectural or long-context synthesis workload';
      confidence = 0.91;
    } else if (L2_REASONING_RE.test(text)) {
      selectedKey = 'L2_LOCAL_REASONING';
      reason = 'Detected 1st-Chair local reasoning / root-cause deliberation signal';
      confidence = 0.93;
    } else if (
      budget === 'l2' ||
      explicitType === 'code' ||
      explicitType === 'refactor' ||
      L2_RE.test(text) ||
      text.length > 240
    ) {
      selectedKey = 'L2_SWE_MOE';
      reason = 'Detected multi-step software engineering / code synthesis workload';
      confidence = 0.93;
    }

    const elapsedNs = Number(process.hrtime.bigint() - startNs);
    const latencyUs = Number((elapsedNs / 1000).toFixed(2));

    totalRouted += 1;
    totalLatencyUs += latencyUs;

    const spec = TIER_CATALOG[selectedKey];
    const endpoint =
      selectedKey === 'L2_5_BURST_120B'
        ? burstHost
        : selectedKey === 'L3_FRONTIER_REFEREE'
          ? 'https://generativelanguage.googleapis.com'
          : ollamaHost;

    return okEnvelope(
      'krusch_route_task',
      `Routed to ${spec.tier} (${spec.model}) in ${latencyUs}µs`,
      {
        tier: spec.tier,
        model: spec.model,
        provider: spec.provider,
        endpoint,
        max_context: spec.max_context,
        cost_tier: spec.cost_tier,
        local_reasoning_model: TIER_CATALOG.L2_LOCAL_REASONING.model,
        system_one_model: THREE_CHAIR_MODELS.first_chair,
        three_chair_models: THREE_CHAIR_MODELS,
        latency_us: latencyUs,
        within_sla: latencyUs < 250,
        confidence,
        reason,
        task_type: explicitType || 'inferred',
        budget_tier: budget
      }
    );
  }

  /**
   * Classify a task and gate KruschStack MCP tool-pack pillars via 1st-Chair System-1
   * (`POST <systemOneHost>/v1/systemone`, 0 output tokens), with deterministic L1 + lexical fallback.
   *
   * @param {object} [params]
   * @param {string} [params.prompt='']
   * @param {string} [params.endpoint]
   * @param {string} [params.model]
   * @param {number} [params.timeoutMs=8000]
   * @param {Function} [params.fetchImpl=globalThis.fetch]
   */
  async function routeTaskSystemOne({
    prompt = '',
    endpoint,
    model,
    timeoutMs = 8000,
    fetchImpl = globalThis.fetch
  } = {}) {
    const effectiveSystemOneEndpoint = endpoint || systemOneHost;
    const effectiveClassifierModel =
      (typeof model === 'string' && model.trim()) ||
      config.systemOneModel ||
      process.env.SYSTEM_ONE_MODEL ||
      THREE_CHAIR_MODELS.first_chair;

    const s1 = await classifyTaskAndPillarsSystemOne({
      prompt,
      endpoint: effectiveSystemOneEndpoint,
      model: effectiveClassifierModel,
      timeoutMs,
      fetchImpl
    });

    if (s1) {
      systemOneRouted += 1;
      const spec = TIER_CATALOG[s1.tier] || TIER_CATALOG.L2_SWE_MOE;
      const targetEndpoint =
        spec.tier === 'L2_5_BURST_120B'
          ? burstHost
          : spec.tier === 'L3_FRONTIER_REFEREE'
            ? 'https://generativelanguage.googleapis.com'
            : ollamaHost;

      return okEnvelope(
        'krusch_route_systemone',
        `System-1 routed to ${spec.tier} (${spec.model}) with primary pillar '${s1.primaryPillar}'`,
        {
          tier: spec.tier,
          model: spec.model,
          endpoint: targetEndpoint,
          recommendedPillar: s1.primaryPillar,
          primaryPillar: s1.primaryPillar,
          recommendedPillars: s1.recommendedPillars,
          needsWriteHarnessProb: s1.needsWriteHarnessProb,
          needsExternalCloudProb: s1.needsCloudEscalationProb,
          needsCloudEscalationProb: s1.needsCloudEscalationProb,
          mode: 'systemone',
          classifierModel: s1.classifierModel,
          systemOneEndpoint: s1.systemOneEndpoint,
          three_chair_models: THREE_CHAIR_MODELS
        }
      );
    }

    const fallback = routeTask({ prompt });
    const lexical = inferLexicalPillarHints(prompt);
    return okEnvelope(
      'krusch_route_systemone',
      `Deterministic fallback routed to ${fallback.data.tier} (${fallback.data.model}) with primary pillar '${lexical.primaryPillar}'`,
      {
        tier: fallback.data.tier,
        model: fallback.data.model,
        endpoint: fallback.data.endpoint,
        recommendedPillar: lexical.primaryPillar,
        primaryPillar: lexical.primaryPillar,
        recommendedPillars: lexical.recommendedPillars,
        needsWriteHarnessProb: lexical.needsWriteHarnessProb,
        needsExternalCloudProb: lexical.needsCloudEscalationProb,
        needsCloudEscalationProb: lexical.needsCloudEscalationProb,
        mode: 'deterministic_fallback',
        classifierModel: effectiveClassifierModel,
        systemOneEndpoint: normalizeSystemOneUrl(effectiveSystemOneEndpoint),
        three_chair_models: THREE_CHAIR_MODELS
      }
    );
  }

  /**
   * Return unified status across all KruschStack engines and router metrics.
   * @param {object} [params]
   * @param {object} [params.engines]
   */
  function getStackStatus({ engines = {}, db = null } = {}) {
    const registeredPillars = [
      'context',
      'git',
      'fs',
      'harness',
      'frontend',
      'workspace',
      'router'
    ];

    const engineStates = {};
    for (const name of registeredPillars) {
      if (name === 'router') {
        engineStates[name] = { ready: true };
      } else {
        engineStates[name] = { ready: Boolean(engines && engines[name]) };
      }
    }

    const auxiliaryEngines = {
      resilience: { ready: Boolean(engines && engines.resilience) },
      actionHarness: { ready: Boolean(engines && engines.actionHarness) },
      groundedHarness: { ready: Boolean(engines && engines.groundedHarness) },
      brickExchange: { ready: Boolean(engines && engines.brickExchange) },
      hydrascope: { ready: Boolean(engines && engines.hydrascope) },
      gitAlignment: { ready: Boolean(engines && engines.gitAlignment) },
      toolGraph: { ready: Boolean(engines && engines.toolGraph) },
      polyglotAudit: { ready: Boolean(engines && engines.polyglotAudit) },
      observability: { ready: Boolean(engines && engines.observability) }
    };

    const brickExchangeTables = [
      'brick_exchange_bricks',
      'brick_exchange_grants',
      'brick_exchange_adoptions'
    ];
    const hydrascopeTables = ['hydrascope_nodes', 'hydrascope_edges'];
    let brickExchangeTablesReady = Boolean(engines && engines.brickExchange);
    let hydrascopeTablesReady = Boolean(engines && engines.hydrascope);
    if (db && typeof db.prepare === 'function') {
      try {
        const rows = db
          .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND (name LIKE 'brick_exchange_%' OR name LIKE 'hydrascope_%')"
          )
          .all();
        const found = new Set(rows.map((r) => r.name));
        brickExchangeTablesReady = brickExchangeTables.every((t) => found.has(t));
        hydrascopeTablesReady = hydrascopeTables.every((t) => found.has(t));
      } catch {
        brickExchangeTablesReady = false;
        hydrascopeTablesReady = false;
      }
    }

    const avgLatencyUs = totalRouted > 0 ? Number((totalLatencyUs / totalRouted).toFixed(2)) : 0;

    return okEnvelope(
      'krusch_stack_status',
      `KruschStack v${VERSION} healthy (${Object.values(engineStates).filter((s) => s.ready).length}/${registeredPillars.length} pillars active)`,
      {
        status: 'healthy',
        version: VERSION,
        ollama_host: ollamaHost,
        burst_host: burstHost,
        system_one_host: systemOneHost,
        engines: engineStates,
        auxiliary_engines: auxiliaryEngines,
        brick_exchange_tables_ready: brickExchangeTablesReady,
        hydrascope_tables_ready: hydrascopeTablesReady,
        router_metrics: {
          total_routed: totalRouted,
          system_one_routed: systemOneRouted,
          avg_latency_us: avgLatencyUs,
          available_tiers: Object.keys(TIER_CATALOG),
          three_chair_models: THREE_CHAIR_MODELS
        }
      }
    );
  }

  return {
    routeTask,
    routeTaskSystemOne,
    classifyTaskWithSystemOne: routeTaskSystemOne,
    getStackStatus
  };
}

/**
 * Convenience top-level envelope helper matching the frozen L0 contract:
 * returns `{ ok: true, tool: 'krusch_route_systemone', summary, data: { tier, recommendedPillar, needsWriteHarnessProb, needsExternalCloudProb, ... } }`.
 */
export async function classifyTaskWithSystemOne(options = {}) {
  const engine = createRouterEngine({ config: options.config || {} });
  return engine.routeTaskSystemOne(options);
}
