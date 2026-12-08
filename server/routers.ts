import { COOKIE_NAME } from "@shared/const";
import { getSessionCookieOptions } from "./_core/cookies";
import { systemRouter } from "./_core/systemRouter";
import { publicProcedure, router } from "./_core/trpc";
import { activityRouter } from "./routers/activity";
import { announcementsRouter } from "./routers/announcements";
import { appsRouter } from "./routers/apps";
import { assetsRouter } from "./routers/assets";
import { audiencesRouter } from "./routers/audiences";
import { binariesRouter } from "./routers/binaries";
import { capabilitiesRouter } from "./routers/capabilities";
import { collectionsRouter } from "./routers/collections";
import { compatibilityRouter } from "./routers/compatibility";
import { creatorRouter } from "./routers/creator";
import { configsRouter } from "./routers/configs";
import { constantsRouter } from "./routers/constants";
import { dashboardRouter } from "./routers/dashboard";
import { devicesRouter } from "./routers/devices";
import { entropyRouter } from "./routers/entropy";
import { endpointsRouter } from "./routers/endpoints";
import { filesRouter } from "./routers/files";
import { hotfixRouter } from "./routers/hotfix";
import { identityRouter } from "./routers/identity";
import { keysRouter } from "./routers/keys";
import { licensesRouter } from "./routers/licenses";
import { librariesRouter } from "./routers/libraries";
import { modulesRouter } from "./routers/modules";
import { organicRouter } from "./routers/organic";
import { packageLabRouter } from "./routers/package-lab";
import { releasesRouter } from "./routers/releases";
import { recoveryRouter } from "./routers/recovery";
import { resilienceRouter } from "./routers/resilience";
import { schedulesRouter } from "./routers/schedules";
import { securityRouter } from "./routers/security";
import { shieldRouter } from "./routers/shield";
import { shellRouter } from "./routers/shell";
import { shadowRouter } from "./routers/shadow";
import { storeRouter } from "./routers/store";
import { telemetryRouter } from "./routers/telemetry";
import { trustRouter } from "./routers/trust";
import { vaultRouter } from "./routers/vault";
import { variantsRouter } from "./routers/variants";
import { workspaceRouter } from "./routers/workspace";

export const appRouter = router({
  system: systemRouter,
  auth: router({
    me: publicProcedure.query((opts) => opts.ctx.user),
    logout: publicProcedure.mutation(({ ctx }) => {
      const cookieOptions = getSessionCookieOptions(ctx.req);
      ctx.res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: -1 });
      return {
        success: true,
      } as const;
    }),
  }),
  apps: appsRouter,
  configs: configsRouter,
  constants: constantsRouter,
  collections: collectionsRouter,
  assets: assetsRouter,
  audiences: audiencesRouter,
  capabilities: capabilitiesRouter,
  shell: shellRouter,
  packageLab: packageLabRouter,
  libraries: librariesRouter,
  devices: devicesRouter,
  entropy: entropyRouter,
  endpoints: endpointsRouter,
  files: filesRouter,
  variants: variantsRouter,
  schedules: schedulesRouter,
  telemetry: telemetryRouter,
  announcements: announcementsRouter,
  store: storeRouter,
  security: securityRouter,
  identity: identityRouter,
  licenses: licensesRouter,
  shield: shieldRouter,
  trust: trustRouter,
  binaries: binariesRouter,
  hotfix: hotfixRouter,
  compatibility: compatibilityRouter,
  creator: creatorRouter,
  vault: vaultRouter,
  organic: organicRouter,
  shadow: shadowRouter,
  resilience: resilienceRouter,
  modules: modulesRouter,
  keys: keysRouter,
  recovery: recoveryRouter,
  releases: releasesRouter,
  activity: activityRouter,
  workspace: workspaceRouter,
  dashboard: dashboardRouter,
});

export type AppRouter = typeof appRouter;
