import { z } from "zod";
import { protectedProcedure, router } from "../_core/trpc";
import { buildResilienceProfile } from "../lib/resilience";
import { getAppById } from "./helpers";

const previewInput = z.object({
  appId: z.number().int().positive(),
  hwid: z.string().max(256).optional(),
  deviceModel: z.string().max(120).optional(),
  manufacturer: z.string().max(80).optional(),
  osName: z.string().max(32).optional(),
  osVersion: z.string().max(40).optional(),
  platform: z.string().max(32).optional(),
  screen: z.string().max(40).optional(),
  ramMb: z.number().int().min(128).max(65_536).optional(),
  cpuCores: z.number().int().min(1).max(32).optional(),
  refreshRate: z.number().int().min(30).max(240).optional(),
  inputRate: z.number().min(0).max(240).optional(),
  frameTimeMs: z.number().min(0).max(1_000).optional(),
  jitterMs: z.number().min(0).max(1_000).optional(),
});

export const resilienceRouter = router({
  preview: protectedProcedure.input(previewInput).query(async ({ input }) => {
    const app = await getAppById(input.appId);
    const { appId: _appId, ramMb, cpuCores, refreshRate, ...rest } = input;
    return {
      app: { slug: app.slug, name: app.name },
      ...buildResilienceProfile({
        ...rest,
        metadata: { ramMb, cpuCores, refreshRate },
      }),
    };
  }),
});
