import type { AttackVector, RagMatch } from "@sentinellog/shared";
import { MITRE_KNOWLEDGE_CORPUS } from "./mitreCorpus.js";

export interface RagQueryInput {
  attackType: AttackVector;
  summary: string;
  sanitizedSnippet: string;
  evasionEnabled: boolean;
  promptInjectionHint: boolean;
}

interface EmbeddingOutput {
  shape?: number[];
  data?: number[][];
}

function lexicalSimilarity(query: string, doc: string): number {
  const qTokens = new Set(
    query
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter((t) => t.length >= 2)
  );
  if (qTokens.size === 0) return 0;
  const dLower = doc.toLowerCase();
  let hits = 0;
  for (const tok of qTokens) {
    if (dLower.includes(tok)) hits += 1;
  }
  return hits / qTokens.size;
}

/**
 * Deterministic local corpus ranking used when Cloudflare Vectorize is unavailable
 * (e.g. local Miniflare dev or Vitest unit tests).
 */
export function queryLocalMitreCorpus(
  input: RagQueryInput,
  topK = 3
): RagMatch[] {
  const queryText = `${input.attackType} ${input.summary} ${input.sanitizedSnippet} ${
    input.evasionEnabled ? "obfuscated encoding evasion" : ""
  } ${input.promptInjectionHint ? "prompt injection override" : ""}`;

  const scored = MITRE_KNOWLEDGE_CORPUS.map((chunk) => {
    const isPrimaryVector =
      chunk.vectors.length === 1 && chunk.vectors.includes(input.attackType);
    const isSecondaryVector =
      chunk.vectors.length > 1 && chunk.vectors.includes(input.attackType);
    const vectorBoost = isPrimaryVector ? 0.65 : isSecondaryVector ? 0.35 : 0;
    const piBoost =
      input.promptInjectionHint && chunk.mitreId === "AML.T0051" ? 0.45 : 0;
    const evasionBoost =
      input.evasionEnabled && chunk.mitreId === "T1027" ? 0.18 : 0;
    const lex = lexicalSimilarity(
      queryText,
      `${chunk.mitreId} ${chunk.title} ${chunk.owasp} ${chunk.text}`
    );
    const score = Number(
      Math.min(0.99, vectorBoost + piBoost + evasionBoost + lex * 0.35).toFixed(3)
    );

    return {
      id: chunk.id,
      mitreId: chunk.mitreId,
      title: chunk.title,
      owasp: chunk.owasp,
      score,
    };
  });

  return scored.sort((a, b) => b.score - a.score).slice(0, topK);
}

/**
 * Queries Cloudflare Vectorize (`MITRE_VECTORIZE`) using Workers AI
 * `@cf/baai/bge-small-en-v1.5` embeddings, with clean fallback to the
 * identical local MITRE/OWASP corpus if remote Vectorize is not connected.
 */
export async function queryMitreRag(
  input: RagQueryInput,
  env: {
    AI?: Ai;
    MITRE_VECTORIZE?: VectorizeIndex;
    EMBEDDING_MODEL_ID?: string;
    ENVIRONMENT?: string;
  },
  topK = 3
): Promise<{ matches: RagMatch[]; source: "vectorize" | "local_corpus" }> {
  const queryText = `Attack vector: ${input.attackType}. Telemetry: ${input.summary}. ${input.sanitizedSnippet}`.slice(
    0,
    512
  );

  if (env.AI && env.MITRE_VECTORIZE && env.ENVIRONMENT !== "local") {
    try {
      const model = (env.EMBEDDING_MODEL_ID ||
        "@cf/baai/bge-small-en-v1.5") as keyof AiModels;
      const emb = (await env.AI.run(model, {
        text: [queryText],
      } as never)) as EmbeddingOutput;

      const vector = emb?.data?.[0];
      if (Array.isArray(vector) && vector.length > 0) {
        const vecRes = await env.MITRE_VECTORIZE.query(vector, {
          topK,
          returnMetadata: "all",
        });

        if (vecRes.matches && vecRes.matches.length > 0) {
          const mapped: RagMatch[] = vecRes.matches.map((m) => {
            const meta = (m.metadata ?? {}) as Record<string, unknown>;
            return {
              id: m.id,
              mitreId: String(meta.mitreId ?? "T1190"),
              title: String(meta.title ?? m.id),
              owasp: String(meta.owasp ?? "OWASP Top 10"),
              score: Number(m.score.toFixed(3)),
            };
          });
          return { matches: mapped, source: "vectorize" };
        }
      }
    } catch (err) {
      console.log(
        JSON.stringify({
          service: "sentinellog-edge-gateway",
          component: "mitre-rag",
          message: "Vectorize unavailable locally; using curated MITRE corpus",
          error: err instanceof Error ? err.message : String(err),
        })
      );
    }
  }

  return {
    matches: queryLocalMitreCorpus(input, topK),
    source: "local_corpus",
  };
}
