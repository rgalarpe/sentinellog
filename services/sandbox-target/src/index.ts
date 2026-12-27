import { createSandboxApp } from "./routes/sandboxRoutes.js";
export { SandboxDBDO } from "./durable-objects/SandboxDBDO.js";

const app = createSandboxApp();

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return app.fetch(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
