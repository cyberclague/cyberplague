import { z } from "zod";
import { adminProcedure, router } from "../_core/trpc";
import { analyzePrng, runPrngFixtures } from "../lib/prng-analyzer";
import { executePrngResponse } from "../lib/response-playbooks";
import { actorName, getAppById } from "./helpers";

const encoding = z.enum(["uint32", "hex", "base64"]);
const source = z.enum(["csprng", "lab_lcg", "lab_mt19937", "unknown"]);
const payload = z.union([
  z.array(z.number().int().min(0).max(0xffff_ffff)).min(1).max(4_096),
  z.string().min(2).max(65_536),
]);

const responseSubject = z
  .object({
    anchorId: z.string().trim().min(1).max(128).optional(),
    leaseId: z.string().trim().min(1).max(128).optional(),
    sessionId: z.string().trim().min(1).max(128).optional(),
    deviceHash: z.string().trim().min(1).max(128).optional(),
    subject: z.string().trim().min(1).max(128).optional(),
    ip: z.string().trim().min(2).max(64).optional(),
  })
  .optional();

const responseOptions = z
  .object({
    mode: z.enum(["observe", "enforce"]).default("observe"),
    subject: responseSubject,
    ttlSec: z.number().int().min(30).max(86_400).optional(),
  })
  .optional();

export const entropyRouter = router({
  /**
   * Analyzes a locally supplied sequence. This endpoint never fetches a URL or
   * accepts a remote sample; the caller must provide the bytes.
   */
  analyze: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        label: z.string().min(1).max(120),
        encoding,
        data: payload,
        source: source.optional(),
        declaredAlgorithm: z.string().max(40).optional(),
        response: responseOptions,
      })
    )
    .mutation(async ({ input, ctx }) => {
      await getAppById(input.appId);
      const report = analyzePrng({
        label: input.label,
        encoding: input.encoding,
        data: input.data,
        source: input.source,
        declaredAlgorithm: input.declaredAlgorithm,
      });
      const response = await executePrngResponse(
        input.appId,
        report,
        input.response,
        actorName(ctx)
      );
      return { ...report, response };
    }),

  /**
   * Runs the built-in lab fixtures. It is a self-test, not a scanner: LCG and
   * MT19937 must be reconstructed, CSPRNG must not.
   */
  fixtures: adminProcedure.mutation(async () => {
    // Self-test only: fixtures never reach the response executor.
    const reports = runPrngFixtures(2_048);
    return {
      generatedAt: new Date().toISOString(),
      results: reports,
      passed:
        reports.find(report => report.label === "lab.csprng")?.determinism.detected ===
          false &&
        reports
          .filter(report => report.label.startsWith("lab.lcg."))
          .every(report => report.determinism.algorithm === "lcg") &&
        reports.find(report => report.label === "lab.mt19937")?.determinism
          .algorithm === "mt19937",
    };
  }),
});
