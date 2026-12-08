import crypto from "node:crypto";

export type PaymentProvider = "mercadopago" | "stripe";
export type PaymentStatus =
  | "pending"
  | "paid"
  | "fulfilled"
  | "failed"
  | "cancelled"
  | "refunded"
  | "chargeback";

export type CreateCheckoutInput = {
  orderReference: string;
  planId: string;
  title: string;
  amountMinor: number;
  currency: "BRL";
  notificationUrl: string;
  payerEmail?: string;
  successUrl?: string;
  failureUrl?: string;
  pendingUrl?: string;
};

export type CheckoutResult = {
  provider: "mercadopago";
  checkoutId: string;
  initPoint?: string;
  sandboxInitPoint?: string;
  qrCode?: string;
  qrCodeBase64?: string;
};

export type NormalizedWebhook = {
  provider: "mercadopago";
  providerEventId: string;
  providerPaymentId: string;
  eventType: string;
  status: PaymentStatus;
  externalReference?: string;
  amountMinor?: number;
  currency?: string;
  payloadHash: string;
  metadata: Record<string, string>;
};

export type ProviderPaymentSnapshot = {
  providerPaymentId: string;
  status: PaymentStatus;
  externalReference?: string;
  amountMinor?: number;
  currency?: string;
};

function required(name: string): string {
  const value = (process.env[name] ?? "").trim();
  if (!value) throw new Error(`[payments] missing required configuration: ${name}`);
  return value;
}

function hmacHex(secret: string, value: string): string {
  return crypto.createHmac("sha256", secret).update(value, "utf8").digest("hex");
}

function constantTimeHexEqual(left: string, right: string): boolean {
  if (!/^[a-f0-9]{64}$/i.test(left) || !/^[a-f0-9]{64}$/i.test(right)) return false;
  return crypto.timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function parseSignature(header: string): { ts: string; v1: string } | null {
  const parts = new Map(
    header
      .split(",")
      .map(part => part.trim().split("=", 2))
      .filter(([key, value]) => key && value)
      .map(([key, value]) => [key.toLowerCase(), value])
  );
  const ts = parts.get("ts");
  const v1 = parts.get("v1");
  return ts && v1 ? { ts, v1 } : null;
}

function mapProviderStatus(status: unknown): PaymentStatus {
  switch (String(status ?? "").toLowerCase()) {
    case "approved":
    case "authorized":
      return "paid";
    case "refunded":
      return "refunded";
    case "charged_back":
    case "chargeback":
      return "chargeback";
    case "cancelled":
    case "cancelled_by_user":
      return "cancelled";
    case "rejected":
      return "failed";
    default:
      return "pending";
  }
}

export class MercadoPagoAdapter {
  readonly provider = "mercadopago" as const;
  private readonly baseUrl: string;

  constructor(
    private readonly config: {
      accessToken?: string;
      webhookSecret?: string;
      baseUrl?: string;
    } = {}
  ) {
    this.baseUrl = (config.baseUrl || process.env.MERCADOPAGO_API_BASE_URL || "https://api.mercadopago.com").replace(/\/$/, "");
  }

  private accessToken(): string {
    return this.config.accessToken || required("MERCADOPAGO_ACCESS_TOKEN");
  }

  private webhookSecret(): string {
    return this.config.webhookSecret || required("MERCADOPAGO_WEBHOOK_SECRET");
  }

  async createCheckout(input: CreateCheckoutInput): Promise<CheckoutResult> {
    if (!Number.isSafeInteger(input.amountMinor) || input.amountMinor <= 0) {
      throw new Error("payment amount must be a positive integer in minor units");
    }
    if (!/^BRL$/.test(input.currency)) throw new Error("only BRL is enabled in this phase");

    const payload: Record<string, unknown> = {
      external_reference: input.orderReference,
      items: [{
        id: input.planId,
        title: input.title,
        quantity: 1,
        currency_id: input.currency,
        unit_price: input.amountMinor / 100,
      }],
      notification_url: input.notificationUrl,
      ...(input.payerEmail ? { payer: { email: input.payerEmail } } : {}),
      ...(input.successUrl || input.failureUrl || input.pendingUrl
        ? { back_urls: { success: input.successUrl, failure: input.failureUrl, pending: input.pendingUrl } }
        : {}),
    };

    const response = await fetch(`${this.baseUrl}/checkout/preferences`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.accessToken()}`,
        "Content-Type": "application/json",
        "X-Idempotency-Key": input.orderReference,
      },
      body: JSON.stringify(payload),
    });
    if (!response.ok) throw new Error(`Mercado Pago preference failed with HTTP ${response.status}`);
    const data = (await response.json()) as Record<string, unknown>;
    const checkoutId = String(data.id || "");
    if (!checkoutId) throw new Error("Mercado Pago preference did not return an id");
    return {
      provider: this.provider,
      checkoutId,
      initPoint: typeof data.init_point === "string" ? data.init_point : undefined,
      sandboxInitPoint: typeof data.sandbox_init_point === "string" ? data.sandbox_init_point : undefined,
    };
  }

  async getPaymentStatus(providerPaymentId: string): Promise<ProviderPaymentSnapshot> {
    if (!/^[A-Za-z0-9._:-]{1,160}$/.test(providerPaymentId)) throw new Error("invalid provider payment id");
    const response = await fetch(`${this.baseUrl}/v1/payments/${encodeURIComponent(providerPaymentId)}`, {
      headers: { Authorization: `Bearer ${this.accessToken()}` },
    });
    if (!response.ok) throw new Error(`Mercado Pago payment lookup failed with HTTP ${response.status}`);
    const data = (await response.json()) as Record<string, unknown>;
    return {
      providerPaymentId,
      status: mapProviderStatus(data.status),
      externalReference: typeof data.external_reference === "string" ? data.external_reference : undefined,
      amountMinor: typeof data.transaction_amount === "number" ? Math.round(data.transaction_amount * 100) : undefined,
      currency: typeof data.currency_id === "string" ? data.currency_id : undefined,
    };
  }

  verifyWebhook(headers: { signature?: string; requestId?: string }, rawBody: Buffer, dataId: string): boolean {
    const signature = headers.signature || "";
    const requestId = headers.requestId || "";
    if (!requestId || !dataId) return false;
    const parsed = parseSignature(signature);
    if (!parsed || !/^\d+$/.test(parsed.ts)) return false;
    const age = Math.abs(Date.now() - Number(parsed.ts) * 1000);
    const maxAgeMs = Number(process.env.MERCADOPAGO_WEBHOOK_MAX_AGE_MS || 300_000);
    if (!Number.isFinite(age) || age > maxAgeMs) return false;
    const manifest = `id:${dataId};request-id:${requestId};ts:${parsed.ts};`;
    return constantTimeHexEqual(parsed.v1, hmacHex(this.webhookSecret(), manifest));
  }

  normalizeWebhook(headers: { requestId?: string }, rawBody: Buffer, queryDataId: string): NormalizedWebhook {
    const payloadHash = crypto.createHash("sha256").update(rawBody).digest("hex");
    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
    } catch {
      throw new Error("invalid Mercado Pago webhook JSON");
    }
    const data = (payload.data && typeof payload.data === "object" ? payload.data : {}) as Record<string, unknown>;
    const providerPaymentId = String(data.id || queryDataId || "");
    if (!providerPaymentId) throw new Error("Mercado Pago webhook has no payment id");
    const eventType = String(payload.type || payload.action || "payment");
    const paymentStatus = payload.status || (payload.resource as Record<string, unknown> | undefined)?.status;
    const amount = Number(payload.transaction_amount ?? (payload.resource as Record<string, unknown> | undefined)?.transaction_amount);
    const externalReference = payload.external_reference || (payload.resource as Record<string, unknown> | undefined)?.external_reference;
    return {
      provider: this.provider,
      providerEventId: `${eventType}:${providerPaymentId}`,
      providerPaymentId,
      eventType,
      status: mapProviderStatus(paymentStatus),
      externalReference: typeof externalReference === "string" ? externalReference : undefined,
      amountMinor: Number.isFinite(amount) && amount >= 0 ? Math.round(amount * 100) : undefined,
      currency: typeof payload.currency_id === "string" ? payload.currency_id : undefined,
      payloadHash,
      metadata: {
        requestId: headers.requestId || "",
        notificationType: typeof payload.type === "string" ? payload.type : "",
      },
    };
  }
}

export function paymentTransitionAllowed(from: PaymentStatus, to: PaymentStatus): boolean {
  if (from === to) return true;
  const transitions: Record<PaymentStatus, PaymentStatus[]> = {
    pending: ["paid", "failed", "cancelled", "refunded", "chargeback"],
    paid: ["fulfilled", "refunded", "chargeback"],
    fulfilled: ["refunded", "chargeback"],
    failed: ["pending", "paid", "cancelled"],
    cancelled: ["pending", "paid"],
    refunded: ["chargeback"],
    chargeback: [],
  };
  return transitions[from].includes(to);
}
