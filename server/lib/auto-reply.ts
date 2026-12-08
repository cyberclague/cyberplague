import { containsBlockedLanguage, normalizeCommunityText } from "./community";

const GEMINI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models";
const DEFAULT_MODEL = "gemini-2.0-flash";
const MAX_INPUT = 2000;

export type AutoReplyResult = {
  allowed: boolean;
  redactedInput: string;
  reply: string | null;
  reason: "ok" | "blocked-language" | "pii-detected" | "provider-failure" | "unsafe-output" | "not-configured";
  piiTypes: string[];
};

type Redaction = { text: string; types: string[] };

/** Redação conservadora: o texto cru nunca é enviado ao provedor externo. */
export function redactPersonalData(value: unknown): Redaction {
  let text = normalizeCommunityText(value).slice(0, MAX_INPUT);
  const types = new Set<string>();
  const replace = (pattern: RegExp, token: string, type: string) => {
    if (pattern.test(text)) types.add(type);
    text = text.replace(pattern, token);
  };

  replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[EMAIL_REDACTED]", "email");
  replace(/(?:\+?\d[\s().-]?){8,}\d/g, "[PHONE_REDACTED]", "phone");
  replace(/\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/g, "[CPF_REDACTED]", "cpf");
  replace(/\b\d{2}\.?\d{3}\.?\d{3}\/??\d{4}-?\d{2}\b/g, "[CNPJ_REDACTED]", "cnpj");
  replace(/\b(?:https?:\/\/|www\.)[^\s<>]+/gi, "[URL_REDACTED]", "url");
  replace(/\b(?:sk|pk|api|token|secret|key)[-_]?[a-z0-9]{12,}\b/gi, "[TOKEN_REDACTED]", "token");
  replace(/\b(?:[0-9a-f]{8}-){4}[0-9a-f]{12}\b/gi, "[ID_REDACTED]", "identifier");
  replace(/\b(?:pix|chave pix)\s*[:=]?\s*[^\s,;]+/gi, "[PIX_REDACTED]", "pix");
  return { text, types: [...types] };
}

function parseModelOutput(value: unknown): string {
  const text = typeof value === "string" ? value : "";
  return text.trim().slice(0, 1000);
}

async function callGemini(apiKey: string, model: string, redactedInput: string): Promise<string> {
  const safeModel = model.replace(/[^a-zA-Z0-9._-]/g, "").slice(0, 100);
  if (!safeModel || !apiKey.trim()) throw new Error("provider-not-configured");
  const response = await fetch(`${GEMINI_ENDPOINT}/${safeModel}:generateContent?key=${encodeURIComponent(apiKey)}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    signal: AbortSignal.timeout(12_000),
    body: JSON.stringify({
      contents: [{ role: "user", parts: [{ text: redactedInput }] }],
      systemInstruction: {
        parts: [{ text: "Você é um moderador seguro. Responda SOMENTE com JSON válido no formato {\"reply\":\"...\"}. Não revele, reconstrua ou peça dados pessoais. Não use linguagem ofensiva. Se a mensagem não puder receber resposta segura, use reply vazio." }],
      },
      generationConfig: { temperature: 0, maxOutputTokens: 180, responseMimeType: "application/json" },
    }),
  });
  if (!response.ok) throw new Error(`provider-http-${response.status}`);
  const payload = (await response.json()) as { candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }> };
  const raw = payload.candidates?.[0]?.content?.parts?.map(part => part.text ?? "").join("") ?? "";
  try {
    const parsed = JSON.parse(raw) as { reply?: unknown };
    return parseModelOutput(parsed.reply);
  } catch {
    return "";
  }
}

export async function generateSafeAutoReply(input: {
  body: unknown;
  apiKey?: string;
  model?: string;
}): Promise<AutoReplyResult> {
  const body = normalizeCommunityText(input.body);
  if (containsBlockedLanguage(body)) {
    return { allowed: false, redactedInput: "", reply: null, reason: "blocked-language", piiTypes: [] };
  }
  const redacted = redactPersonalData(body);
  if (!redacted.text || redacted.types.length > 0) {
    return { allowed: false, redactedInput: redacted.text, reply: null, reason: "pii-detected", piiTypes: redacted.types };
  }
  if (!input.apiKey || !input.model) {
    return { allowed: false, redactedInput: redacted.text, reply: null, reason: "not-configured", piiTypes: [] };
  }
  try {
    const reply = await callGemini(input.apiKey, input.model || DEFAULT_MODEL, redacted.text);
    const outputRedaction = redactPersonalData(reply);
    if (!reply || outputRedaction.types.length > 0 || containsBlockedLanguage(reply)) {
      return { allowed: false, redactedInput: redacted.text, reply: null, reason: "unsafe-output", piiTypes: outputRedaction.types };
    }
    return { allowed: true, redactedInput: redacted.text, reply, reason: "ok", piiTypes: [] };
  } catch {
    return { allowed: false, redactedInput: redacted.text, reply: null, reason: "provider-failure", piiTypes: [] };
  }
}

export { DEFAULT_MODEL };
