import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  THREE_CHAIR_MODELS,
  createRouterEngine,
  classifyTaskWithSystemOne,
  classifyTaskAndPillarsSystemOne
} from '../src/engines/router-engine.js';

describe('Router Engine — 3-Chair Wave82/System-1 Topology & Tool-Pack Pillar Gating', () => {
  test('THREE_CHAIR_MODELS and TIER_CATALOG reflect vllm-d3 + qwen4-35b-a3b:arete-wave82 + gemma4:e2b', () => {
    assert.deepEqual(THREE_CHAIR_MODELS, {
      first_chair: 'vllm-d3:q4_k_m',
      second_chair: 'qwen4-35b-a3b:arete-wave82',
      third_chair: 'gemma4:e2b'
    });
    assert.equal(Object.isFrozen(THREE_CHAIR_MODELS), true);

    const router = createRouterEngine({ config: {} });

    const sweRoute = router.routeTask({
      prompt: 'Refactor the AST symbol indexer and add unit tests',
      task_type: 'code'
    });
    assert.equal(sweRoute.ok, true);
    assert.equal(sweRoute.data.tier, 'L2_SWE_MOE');
    assert.equal(sweRoute.data.model, 'qwen4-35b-a3b:arete-wave82');
    assert.equal(sweRoute.data.max_context, 32768);

    // Preserve L2_LOCAL_REASONING backward compatibility for budget_tier: 'first_chair' and task_type: 'reasoning'
    const reasoningByBudget = router.routeTask({
      prompt: 'Investigate lock contention',
      budget_tier: 'first_chair'
    });
    assert.equal(reasoningByBudget.data.tier, 'L2_LOCAL_REASONING');
    assert.equal(reasoningByBudget.data.model, 'qwen4-35b-a3b:arete-wave82');
    assert.equal(reasoningByBudget.data.max_context, 32768);

    const reasoningByType = router.routeTask({
      prompt: 'Formulate root-cause hypothesis',
      task_type: 'reasoning'
    });
    assert.equal(reasoningByType.data.tier, 'L2_LOCAL_REASONING');
    assert.equal(reasoningByType.data.model, 'qwen4-35b-a3b:arete-wave82');
  });

  test('routeTaskSystemOne classifies tier + 7 KruschStack pillars in a single /v1/systemone prefill pass', async () => {
    let capturedUrl = '';
    let capturedBody = null;

    const router = createRouterEngine({
      config: {
        ollamaHost: 'http://127.0.0.1:11434',
        burstHost: 'http://127.0.0.1:11435',
        systemOneHost: 'http://127.0.0.1:18080/v1/chat/completions/, http://127.0.0.1:18081'
      }
    });

    const mockFetch = async (url, init) => {
      capturedUrl = String(url);
      capturedBody = JSON.parse(init.body);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          model: 'vllm-d3:q4_k_m',
          answers: {
            tier: {
              choice: 'L2_SWE_MOE',
              confidence: 0.86,
              probabilities: {
                L1_FAST_LOCAL: 0.04,
                L2_SWE_MOE: 0.86,
                L2_5_BURST_120B: 0.07,
                L3_FRONTIER_REFEREE: 0.03
              }
            },
            primary_pillar: {
              choice: 'git',
              confidence: 0.72,
              probabilities: {
                context: 0.22,
                git: 0.72,
                fs: 0.02,
                harness: 0.01,
                frontend: 0.01,
                workspace: 0.01,
                router: 0.01
              }
            },
            needs_write_harness: { noul: 0.81 },
            needs_cloud_escalation: { noul: 0.06 }
          }
        })
      };
    };

    const res = await router.routeTaskSystemOne({
      prompt: 'Trace inbound AST callers of createRouterEngine and stage a 2PC refactor diff',
      fetchImpl: mockFetch
    });

    assert.equal(capturedUrl, 'http://127.0.0.1:18080/v1/systemone');
    assert.equal(capturedBody.model, 'vllm-d3:q4_k_m');
    assert.deepEqual(Object.keys(capturedBody.questions.tier.criteria), [
      'L1_FAST_LOCAL',
      'L2_SWE_MOE',
      'L2_5_BURST_120B',
      'L3_FRONTIER_REFEREE'
    ]);
    assert.deepEqual(Object.keys(capturedBody.questions.primary_pillar.criteria).sort(), [
      'context',
      'frontend',
      'fs',
      'git',
      'harness',
      'router',
      'workspace'
    ]);
    assert.equal(capturedBody.questions.needs_write_harness.type, 'noul');
    assert.equal(capturedBody.questions.needs_cloud_escalation.type, 'noul');

    assert.equal(res.ok, true);
    assert.equal(res.tool, 'krusch_route_systemone');
    assert.equal(res.data.mode, 'systemone');
    assert.equal(res.data.tier, 'L2_SWE_MOE');
    assert.equal(res.data.model, 'qwen4-35b-a3b:arete-wave82');
    assert.equal(res.data.endpoint, 'http://127.0.0.1:11434');
    assert.equal(res.data.primaryPillar, 'git');
    assert.equal(res.data.recommendedPillar, 'git');
    // Includes secondary pillar 'context' (>= 0.20) and 'harness' (needsWriteHarnessProb >= 0.60)
    assert.deepEqual(res.data.recommendedPillars, ['git', 'context', 'harness']);
    assert.equal(res.data.needsWriteHarnessProb, 0.81);
    assert.equal(res.data.needsExternalCloudProb, 0.06);
    assert.equal(res.data.needsCloudEscalationProb, 0.06);

    const directEnv = await classifyTaskWithSystemOne({
      prompt: 'Trace inbound AST callers of createRouterEngine',
      fetchImpl: mockFetch
    });
    assert.equal(directEnv.ok, true);
    assert.equal(directEnv.tool, 'krusch_route_systemone');
    assert.equal(directEnv.data.recommendedPillar, 'git');
    assert.equal(directEnv.data.needsExternalCloudProb, 0.06);

    const status = router.getStackStatus();
    assert.equal(status.data.router_metrics.system_one_routed, 1);
  });

  test('routeTaskSystemOne promotes to L3_FRONTIER_REFEREE when needs_cloud_escalation >= 0.80', async () => {
    const router = createRouterEngine();
    const res = await router.routeTaskSystemOne({
      prompt: 'Audit STRIDE threat model and cryptographic Ed25519 brick verification',
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          answers: {
            tier: {
              choice: 'L2_SWE_MOE',
              probabilities: { L2_SWE_MOE: 0.70, L3_FRONTIER_REFEREE: 0.30 }
            },
            primary_pillar: {
              choice: 'context',
              probabilities: { context: 0.85, git: 0.15 }
            },
            needs_write_harness: { noul: 0.10 },
            needs_cloud_escalation: { noul: 0.88 }
          }
        })
      })
    });

    assert.equal(res.ok, true);
    assert.equal(res.data.mode, 'systemone');
    assert.equal(res.data.tier, 'L3_FRONTIER_REFEREE');
    assert.equal(res.data.model, 'gemini-4-argon');
    assert.equal(res.data.endpoint, 'https://generativelanguage.googleapis.com');
  });

  test('classifyTaskAndPillarsSystemOne rejects prototype pollution and invalid probability bounds', async () => {
    const inheritedProbs = Object.create({ git: 0.92 });
    const badAnswersList = [
      {
        tier: { choice: 'toString', probabilities: { L1_FAST_LOCAL: 0.9 } },
        primary_pillar: { choice: 'git', probabilities: { git: 0.9 } },
        needs_write_harness: { noul: 0.1 },
        needs_cloud_escalation: { noul: 0.1 }
      },
      {
        tier: { choice: 'L2_SWE_MOE', probabilities: { L2_SWE_MOE: 0.9 } },
        primary_pillar: { choice: '__proto__', probabilities: { git: 0.9 } },
        needs_write_harness: { noul: 0.1 },
        needs_cloud_escalation: { noul: 0.1 }
      },
      {
        tier: { choice: 'L2_SWE_MOE', probabilities: { L2_SWE_MOE: 0.9 } },
        primary_pillar: { choice: 'git', probabilities: inheritedProbs },
        needs_write_harness: { noul: 0.1 },
        needs_cloud_escalation: { noul: 0.1 }
      },
      {
        tier: { choice: 'L2_SWE_MOE', probabilities: { L2_SWE_MOE: 1.4 } },
        primary_pillar: { choice: 'git', probabilities: { git: 0.9 } },
        needs_write_harness: { noul: 0.1 },
        needs_cloud_escalation: { noul: 0.1 }
      },
      {
        tier: { choice: 'L2_SWE_MOE', probabilities: { L2_SWE_MOE: 0.9 } },
        primary_pillar: { choice: 'git', probabilities: { git: 0.9 } },
        needs_write_harness: { noul: Number.NaN },
        needs_cloud_escalation: { noul: 0.1 }
      }
    ];

    for (const answers of badAnswersList) {
      const parsed = await classifyTaskAndPillarsSystemOne({
        prompt: 'Inspect repository symbols',
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          json: async () => ({ answers })
        })
      });
      assert.equal(parsed, null);
    }
  });

  test('routeTaskSystemOne falls back gracefully to deterministic routeTask + lexical pillar hint when offline', async () => {
    const router = createRouterEngine({
      config: {
        ollamaHost: 'http://127.0.0.1:11434',
        systemOneHost: 'http://127.0.0.1:18080'
      }
    });

    const offlineFetch = async () => {
      throw new Error('connect ECONNREFUSED 127.0.0.1:18080');
    };

    const fsFallback = await router.routeTaskSystemOne({
      prompt: 'Locate systemd unit files and read_page on /etc/fstab',
      fetchImpl: offlineFetch
    });
    assert.equal(fsFallback.ok, true);
    assert.equal(fsFallback.tool, 'krusch_route_systemone');
    assert.equal(fsFallback.data.mode, 'deterministic_fallback');
    assert.equal(fsFallback.data.primaryPillar, 'fs');
    assert.ok(fsFallback.data.recommendedPillars.includes('fs'));

    const codeWriteFallback = await router.routeTaskSystemOne({
      prompt: 'Search AST dependency graph in git and refactor the component schema',
      fetchImpl: offlineFetch
    });
    assert.equal(codeWriteFallback.ok, true);
    assert.equal(codeWriteFallback.data.mode, 'deterministic_fallback');
    assert.equal(codeWriteFallback.data.tier, 'L2_SWE_MOE');
    assert.equal(codeWriteFallback.data.model, 'qwen4-35b-a3b:arete-wave82');
    assert.equal(codeWriteFallback.data.primaryPillar, 'git');
    assert.ok(codeWriteFallback.data.recommendedPillars.includes('harness'));
    assert.ok(codeWriteFallback.data.needsWriteHarnessProb >= 0.6);
  });
});
