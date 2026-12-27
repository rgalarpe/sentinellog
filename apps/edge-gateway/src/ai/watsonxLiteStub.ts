/**
 * SentinelLog — Documented Drop-In IBM watsonx.ai Lite Adapter Stub.
 *
 * Architectural completeness per ADR-003 (Adapter Pattern):
 * SentinelLog runs 100% on Cloudflare Workers Free using IBM Granite 4.0 H Micro
 * (`@cf/ibm-granite/granite-4.0-h-micro` via `CloudflareGraniteProvider`) with
 * zero live IBM Cloud dependencies. To route inference to an IBM Cloud
 * `watsonx.ai` Lite endpoint in the future, wire this adapter via `SocAnalystProvider`
 * with an IAM Bearer token and `WATSONX_PROJECT_ID`.
 */

import type { AiTriageAnalysis } from "@sentinellog/shared";
import type { WaitUntilContext } from "../observability/langfuse.js";
import type { SocAnalystProvider, SocTriageInput } from "./provider.js";

export interface WatsonxLiteConfig {
  endpointUrl: string;
  projectId: string;
  iamApiKey: string;
  modelId?: string;
}

export class WatsonxLiteProvider implements SocAnalystProvider {
  readonly id = "ibm-watsonx-lite" as const;
  readonly modelName: string;

  constructor(private readonly config: WatsonxLiteConfig) {
    this.modelName = config.modelId ?? "ibm/granite-3-8b-instruct";
  }

  async analyze(
    _input: SocTriageInput,
    _ctx?: WaitUntilContext
  ): Promise<AiTriageAnalysis> {
    throw new Error(
      `WatsonxLiteProvider is an architectural drop-in stub (configured project: ${this.config.projectId}). Active SentinelLog runtime uses CloudflareGraniteProvider (@cf/ibm-granite/granite-4.0-h-micro).`
    );
  }
}
