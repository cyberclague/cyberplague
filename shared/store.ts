export const STORE_CURRENCIES = ["BRL", "USD", "EUR"] as const;
export type StoreCurrency = (typeof STORE_CURRENCIES)[number];

export const STORE_CHECKOUT_MODES = ["external_link", "whatsapp", "manual"] as const;
export type StoreCheckoutMode = (typeof STORE_CHECKOUT_MODES)[number];

export const STORE_PRODUCT_LIMIT = 50;

export type StoreProduct = {
  id: string;
  name: string;
  description: string;
  priceCents: number;
  compareAtCents: number | null;
  durationDays: number | null;
  maxDevices: number | null;
  badge: string | null;
  active: boolean;
  sortOrder: number;
  deliveryNote: string | null;
};

export type StoreDocument = {
  enabled: boolean;
  title: string;
  description: string;
  currency: StoreCurrency;
  checkoutMode: StoreCheckoutMode;
  checkoutUrl: string | null;
  whatsappNumber: string | null;
  deliveryInstructions: string;
  supportContact: string;
  products: StoreProduct[];
};

export type PublicStore = {
  app: { slug: string; name: string };
  environment: "production";
  version: number;
  updatedAt: string | null;
  enabled: boolean;
  title: string;
  description: string;
  currency: StoreCurrency;
  checkoutMode: StoreCheckoutMode;
  checkoutUrl: string | null;
  whatsappNumber: string | null;
  deliveryInstructions: string;
  supportContact: string;
  products: StoreProduct[];
};

export const DEFAULT_STORE_DOCUMENT: StoreDocument = {
  enabled: false,
  title: "Loja oficial",
  description: "Escolha o plano ideal e receba sua chave de acesso.",
  currency: "BRL",
  checkoutMode: "manual",
  checkoutUrl: null,
  whatsappNumber: null,
  deliveryInstructions:
    "Após a confirmação do pagamento, a chave é enviada pelo canal de suporte informado. Guarde a chave e ative no aplicativo.",
  supportContact: "",
  products: [],
};
