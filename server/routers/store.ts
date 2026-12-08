import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import { getStoreDocument, saveStoreDocument } from "../lib/store";
import { actorName, getAppById } from "./helpers";

const productSchema = z.object({
  id: z.string().trim().max(64).optional(),
  name: z.string().trim().min(2).max(120),
  description: z.string().max(2000).default(""),
  priceCents: z.number().int().min(0).max(100_000_000),
  compareAtCents: z.number().int().min(0).max(100_000_000).nullable().optional(),
  durationDays: z.number().int().min(0).max(36_500).nullable().optional(),
  maxDevices: z.number().int().min(0).max(10_000).nullable().optional(),
  badge: z.string().trim().max(40).nullable().optional(),
  active: z.boolean().default(true),
  sortOrder: z.number().int().min(0).max(100_000).default(0),
  deliveryNote: z.string().trim().max(500).nullable().optional(),
});

const storeDocumentSchema = z
  .object({
    enabled: z.boolean(),
    title: z.string().trim().min(1).max(120),
    description: z.string().max(2000),
    currency: z.enum(["BRL", "USD", "EUR"]),
    checkoutMode: z.enum(["external_link", "whatsapp", "manual"]),
    checkoutUrl: z.string().trim().max(2048).nullable(),
    whatsappNumber: z.string().trim().max(40).nullable(),
    deliveryInstructions: z.string().max(2000),
    supportContact: z.string().trim().max(200),
    products: z.array(productSchema).max(50),
  })
  .superRefine((document, ctx) => {
    if (document.checkoutMode === "external_link") {
      if (!document.checkoutUrl) {
        ctx.addIssue({
          code: "custom",
          path: ["checkoutUrl"],
          message: "Informe a URL de checkout para o modo link externo.",
        });
      } else if (!/^https?:\/\/\S+$/i.test(document.checkoutUrl)) {
        ctx.addIssue({
          code: "custom",
          path: ["checkoutUrl"],
          message: "A URL de checkout precisa começar com http:// ou https://.",
        });
      }
    }

    if (document.checkoutUrl && !/^https?:\/\/\S+$/i.test(document.checkoutUrl)) {
      ctx.addIssue({
        code: "custom",
        path: ["checkoutUrl"],
        message: "A URL de checkout precisa começar com http:// ou https://.",
      });
    }

    if (document.checkoutMode === "whatsapp") {
      const digits = (document.whatsappNumber ?? "").replace(/\D/g, "");
      if (digits.length < 10 || digits.length > 20) {
        ctx.addIssue({
          code: "custom",
          path: ["whatsappNumber"],
          message: "Informe o WhatsApp com DDI e DDD, só números.",
        });
      }
    }

    const seen = new Set<string>();
    document.products.forEach((product, index) => {
      if (product.id && seen.has(product.id)) {
        ctx.addIssue({
          code: "custom",
          path: ["products", index, "id"],
          message: "ID de produto duplicado.",
        });
      }
      if (product.id) seen.add(product.id);
    });
  });

export const storeRouter = router({
  get: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return getStoreDocument(input.appId);
    }),

  save: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), document: storeDocumentSchema }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const actor = actorName(ctx);
      const saved = await saveStoreDocument({
        appId: app.id,
        document: input.document,
        actor,
        note: "Publicação da loja",
      });
      await logActivity({
        appId: app.id,
        actor,
        action: "store.publish",
        entity: "config",
        entityId: "production/store",
        meta: {
          version: saved.version,
          enabled: saved.document.enabled,
          products: saved.document.products.length,
          checkoutMode: saved.document.checkoutMode,
        },
      });
      return {
        ok: true,
        version: saved.version,
        updatedAt: saved.updatedAt,
      };
    }),
});
