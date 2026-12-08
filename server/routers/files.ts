import { z } from "zod";
import { protectedProcedure, router } from "../_core/trpc";
import { buildFileTree, compareReport, listFileReports } from "../lib/files";
import { getAppById } from "./helpers";

export const filesRouter = router({
  tree: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        environment: z.enum(["development", "staging", "production"]).default("production"),
        q: z.string().max(120).optional(),
        hwid: z.string().max(128).optional(),
      })
    )
    .query(async ({ input }) => {
      const app = await getAppById(input.appId);
      const tree = await buildFileTree(app, input.environment, input.q);
      if (!input.hwid) return { ...tree, report: null, comparison: null };
      const reports = await listFileReports(input.appId, input.hwid, 1);
      if (reports.length === 0) return { ...tree, report: null, comparison: null };
      return {
        ...tree,
        report: reports[0],
        comparison: compareReport(reports[0], tree),
      };
    }),

  reports: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        hwid: z.string().max(128).optional(),
        limit: z.number().int().min(1).max(100).default(20),
      })
    )
    .query(async ({ input }) => listFileReports(input.appId, input.hwid, input.limit)),
});
