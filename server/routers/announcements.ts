import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import {
  createAnnouncement,
  listAnnouncements,
  removeAnnouncement,
  updateAnnouncement,
} from "../lib/announcements";
import { logActivity } from "../lib/audit";
import { actorName, getAppById } from "./helpers";

const announcementSchema = z.object({
  title: z.string().min(1).max(160),
  body: z.string().min(1).max(4000),
  severity: z.enum(["info", "warning", "critical"]).default("info"),
  audienceTags: z.array(z.string().max(40)).max(20).optional(),
  startsAt: z.date().nullable().optional(),
  endsAt: z.date().nullable().optional(),
  active: z.boolean().optional(),
  dismissible: z.boolean().optional(),
});

export const announcementsRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => listAnnouncements(input.appId)),

  create: adminProcedure
    .input(announcementSchema.extend({ appId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const created = await createAnnouncement({
        ...input,
        createdBy: actorName(ctx),
      });
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "announcement.create",
        entity: "announcement",
        entityId: created.id,
        meta: { title: created.title, severity: created.severity },
      });
      return created;
    }),

  update: adminProcedure
    .input(announcementSchema.partial().extend({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const { id, ...patch } = input;
      const updated = await updateAnnouncement(id, patch);
      await logActivity({
        appId: updated.appId,
        actor: actorName(ctx),
        action: "announcement.update",
        entity: "announcement",
        entityId: updated.id,
      });
      return updated;
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      await removeAnnouncement(input.id);
      await logActivity({
        actor: actorName(ctx),
        action: "announcement.delete",
        entity: "announcement",
        entityId: input.id,
      });
      return { ok: true };
    }),
});
