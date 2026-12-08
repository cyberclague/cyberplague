import { and, eq } from "drizzle-orm";
import { licenses, paymentOrders, type PaymentOrder } from "../../drizzle/schema";
import { getDb } from "../db";
import { logActivity } from "./audit";
import {
  decryptLicenseKey,
  encryptLicenseKey,
  generateLicenseKey,
  hashLicenseKey,
} from "./licensing";
import { ApiError, notFound } from "./http-error";

export type FulfilledPayment = {
  order: PaymentOrder;
  licenseId: number;
  licenseKey: string;
  alreadyFulfilled: boolean;
};

/**
 * Emite a licença sob lock da ordem. Repetições do webhook retornam a mesma
 * licença e nunca criam uma segunda chave para a mesma ordem.
 */
export async function fulfillPaidPaymentOrder(orderId: number): Promise<FulfilledPayment> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  return db.transaction(async tx => {
    const rows = await tx
      .select()
      .from(paymentOrders)
      .where(eq(paymentOrders.id, orderId))
      .for("update");
    const order = rows[0];
    if (!order) throw notFound("Payment order not found");

    if (order.status === "fulfilled" && order.licenseId) {
      const existing = await tx
        .select({ id: licenses.id, keyCiphertext: licenses.keyCiphertext })
        .from(licenses)
        .where(eq(licenses.id, order.licenseId))
        .limit(1);
      if (!existing[0]) throw new ApiError(409, "license_fulfillment_inconsistent", "Fulfilled order has no license record");
      return {
        order,
        licenseId: existing[0].id,
        licenseKey: decryptLicenseKey(existing[0].keyCiphertext),
        alreadyFulfilled: true,
      };
    }

    if (order.status !== "paid") {
      throw new ApiError(409, "payment_not_paid", "Only a paid order can issue a license");
    }

    const key = generateLicenseKey();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + order.durationDays * 24 * 60 * 60 * 1000);
    const inserted = await tx.insert(licenses).values({
      appId: order.appId,
      keyHash: hashLicenseKey(key),
      keyCiphertext: encryptLicenseKey(key),
      keyPreview: `${key.slice(0, 15)}…${key.slice(-4)}`,
      label: `Pedido ${order.publicReference}`,
      plan: order.planId,
      durationDays: order.durationDays,
      maxDevices: 1,
      startsAt: now,
      expiresAt,
      createdBy: "payment:webhook",
      notes: "Emitida por pagamento confirmado no PSP",
      metadataJson: { paymentOrderId: order.id, provider: order.provider },
    });
    const licenseId = Number(inserted[0].insertId);
    if (!Number.isSafeInteger(licenseId) || licenseId <= 0) {
      throw new ApiError(500, "license_fulfillment_failed", "License insert did not return an id");
    }

    await tx
      .update(paymentOrders)
      .set({ status: "fulfilled", licenseId, updatedAt: now })
      .where(and(eq(paymentOrders.id, order.id), eq(paymentOrders.status, "paid")));

    await logActivity({
      appId: order.appId,
      actor: "payment:webhook",
      action: "license.issue.payment",
      entity: "paymentOrder",
      entityId: order.id,
      meta: { licenseId, provider: order.provider, planId: order.planId },
    });

    return { order: { ...order, status: "fulfilled", licenseId }, licenseId, licenseKey: key, alreadyFulfilled: false };
  });
}
