# Arquitetura modular de pagamentos — Mercado Pago / Stripe

**Estado:** desenho aprovado para implementação em sandbox  
**Moeda inicial:** BRL  
**País inicial:** Brasil  
**Domínio placeholder:** `https://api.cyberplague.official`

## 1. Princípios

1. O Cyber Plague nunca recebe nem armazena PAN, CVV, CVC ou dados bancários completos.
2. O cliente paga no checkout oficial/tokenizado do PSP.
3. O retorno do navegador/app não libera licença.
4. A confirmação confiável é o webhook assinado e, quando necessário, uma consulta server-to-server ao PSP.
5. Todo evento externo é validado, deduplicado e convertido para um formato interno.
6. A licença só é emitida uma vez para uma ordem paga e elegível.
7. Mercado Pago é o primeiro adaptador; Stripe deve implementar o mesmo contrato sem alterar o domínio de pagamentos.

## 2. Fluxo canônico

```text
App/Painel escolhe plano
        |
        v
POST /payments/orders
        |
        v
PaymentProviderAdapter.createCheckout()
        |
        v
URL/QR do checkout oficial do PSP
        |
        v
Cliente paga no PSP
        |
        v
POST /webhooks/payments/mercadopago
        |
        v
validar assinatura + timestamp + tamanho + replay
        |
        v
normalizar evento + idempotência por providerEventId
        |
        v
confirmar status no PSP quando necessário
        |
        v
payment_order = paid
        |
        v
emitir licença exatamente uma vez
```

`pending` nunca emite licença. `failed` e `cancelled` não emitem. `refunded` e `chargeback` revogam ou suspendem conforme a política da licença.

## 3. Contrato interno do adaptador

O domínio não deve importar SDK específico do Mercado Pago ou Stripe. A implementação deve seguir um contrato semelhante a:

```ts
export type PaymentProvider = "mercadopago" | "stripe";
export type PaymentStatus =
  | "pending"
  | "paid"
  | "failed"
  | "cancelled"
  | "refunded"
  | "chargeback";

export type CreateCheckoutInput = {
  orderId: string;
  planId: string;
  title: string;
  amountMinor: number;
  currency: "BRL";
  customerReference?: string;
  successUrl: string;
  failureUrl: string;
  pendingUrl: string;
  expiresAt: string;
};

export type CheckoutResult = {
  providerCheckoutId: string;
  checkoutUrl: string;
  qrCode?: string;
  qrCodeBase64?: string;
  expiresAt?: string;
};

export type NormalizedPaymentEvent = {
  provider: PaymentProvider;
  providerEventId: string;
  providerPaymentId?: string;
  providerOrderId?: string;
  orderId?: string;
  status: PaymentStatus;
  amountMinor?: number;
  currency?: string;
  occurredAt?: string;
  payloadHash: string;
};

export interface PaymentProviderAdapter {
  createCheckout(input: CreateCheckoutInput): Promise<CheckoutResult>;
  verifyWebhook(headers: Record<string, string>, rawBody: Buffer): Promise<boolean>;
  normalizeWebhook(headers: Record<string, string>, rawBody: Buffer): Promise<NormalizedPaymentEvent[]>;
  getPaymentStatus(providerPaymentId: string): Promise<NormalizedPaymentEvent>;
}
```

A implementação do Stripe poderá trocar somente o adaptador e a configuração de webhook. O serviço de pedidos, ledger, emissão e revogação de licença permanece o mesmo.

## 4. Modelo mínimo de dados

### `payment_orders`

- `id` — identificador interno não previsível;
- `publicReference` — referência pública curta, sem dados pessoais;
- `provider`;
- `providerCheckoutId`;
- `providerPaymentId`;
- `planId`;
- `customerReferenceHash` opcional;
- `amountMinor`;
- `currency`;
- `status`;
- `licenseId` quando emitida;
- `createdAt`, `updatedAt`, `paidAt`, `closedAt`.

Restrições:

- valor inteiro em centavos, nunca `float`;
- moeda limitada a `BRL` no primeiro catálogo;
- `provider + providerCheckoutId` único;
- transição de estado validada no domínio.

### `payment_events`

- `id`;
- `provider`;
- `providerEventId` único por provedor;
- `providerPaymentId` opcional;
- `eventType` interno;
- `status` normalizado;
- `payloadHash` SHA-256;
- `receivedAt`, `processedAt`;
- `processingStatus`: `received`, `processed`, `ignored`, `failed`;
- `errorCode` sem segredo;
- `metadataJson` somente com campos allowlisted.

Não armazenar o corpo bruto do webhook como coluna permanente. Se for necessário diagnóstico temporário, usar retenção curta, criptografia e redaction explícito.

### `payment_plans`

Catálogo inicial:

| `planId` | Duração | Moeda | Preço inicial |
|---|---:|---|---:|
| `cyber-1d` | 1 dia | BRL | configurável |
| `cyber-7d` | 7 dias | BRL | configurável |
| `cyber-16d` | 16 dias | BRL | configurável |
| `cyber-30d` | 30 dias | BRL | configurável |

Cada preço deve possuir versão, vigência, status e autor da alteração. O pedido grava o preço no momento da criação; alterações posteriores não mudam pedidos existentes.

## 5. Regras de webhook

- Aceitar somente `POST`.
- Usar endpoint separado do tRPC/painel.
- Limitar corpo antes do parse.
- Preservar o `rawBody` apenas em memória para validação de assinatura.
- Validar assinatura oficial do provedor.
- Validar timestamp/janela de tolerância quando o provedor fornecer.
- Rejeitar replay por `providerEventId` já processado, mantendo resposta idempotente.
- Não confiar em `amount`, `status` ou `orderId` enviados pelo cliente.
- Confirmar a ordem no PSP quando o evento for ambíguo.
- Responder rapidamente após persistir o evento validado; processar emissão em worker transacional.
- Nunca colocar token, assinatura ou corpo bruto em logs.

## 6. Máquina de estados

```text
pending -> paid -> fulfilled
pending -> failed
pending -> cancelled
paid -> refunded
paid -> chargeback
fulfilled -> refunded
fulfilled -> chargeback
```

Regras:

- `pending` mantém a licença ausente e o pedido aberto.
- `paid` é condição necessária, mas a emissão deve ser idempotente.
- `fulfilled` significa que a licença foi emitida/vinculada.
- `refunded` e `chargeback` criam evento de revogação; não apagar o histórico.
- Eventos fora de ordem não podem reativar uma licença revogada por chargeback.

## 7. Segurança de credenciais

Variáveis previstas para sandbox, fora do APK e fora do banco:

```text
PAYMENTS_PROVIDER=mercadopago
PAYMENTS_ENV=sandbox
MERCADOPAGO_ACCESS_TOKEN=
MERCADOPAGO_WEBHOOK_SECRET=
PAYMENTS_PUBLIC_BASE_URL=https://api.cyberplague.official
```

Na etapa de produção, os valores devem ser fornecidos por cofre/KMS ou mecanismo equivalente. Não serão adicionados ao repositório, `app.config.json`, assets, logs ou mensagens do aplicativo.

## 8. Testes obrigatórios de sandbox

1. Criar checkout Pix.
2. Criar checkout de cartão usando somente dados de teste do PSP.
3. Receber evento `pending` e confirmar que nenhuma licença foi liberada.
4. Receber evento `paid` e confirmar uma única emissão.
5. Reenviar o mesmo webhook e confirmar idempotência.
6. Alterar assinatura e confirmar rejeição.
7. Alterar timestamp/replay e confirmar rejeição.
8. Enviar valor divergente e confirmar que a ordem não é marcada como paga.
9. Processar falha/cancelamento.
10. Processar reembolso.
11. Processar chargeback e confirmar revogação imediata.
12. Simular evento fora de ordem.
13. Confirmar que logs não contêm token, cartão, CVV ou payload bruto.
14. Confirmar que Stripe poderá usar o mesmo contrato em testes unitários sem dependência do Mercado Pago.

## 9. Ordem de implementação

1. Criar tipos e máquina de estados no domínio.
2. Criar migração não destrutiva das tabelas de pagamentos.
3. Implementar `MercadoPagoAdapter` atrás da interface.
4. Criar criação de pedido/checkout.
5. Criar endpoint de webhook com raw body e verificação.
6. Criar worker idempotente de conciliação/emissão.
7. Adicionar testes de contrato para Mercado Pago e um adaptador fake.
8. Adicionar `StripeAdapter` somente depois de o contrato estar estável.
9. Integrar a loja aos quatro planos.
10. Fazer deploy sandbox e validar com URL pública final; `api.cyberplague.official` permanece placeholder até a propagação do domínio.


## 10. Implementação aplicada nesta etapa

- Migração Drizzle `0025_payment_sandbox.sql` criada para `paymentPlans`, `paymentOrders` e `paymentEvents`, com valores em centavos, BRL, estados limitados e unicidade por provedor/evento.
- `MercadoPagoAdapter` implementado sem SDK e sem token hardcoded. A criação usa Preferences/Checkout Pro, `external_reference`, `X-Idempotency-Key` e URLs retornadas pelo PSP.
- Webhook REST disponível em `POST /api/v1/payments/webhooks/mercadopago`. O raw body é capturado antes do parser JSON global, a assinatura `x-signature` é validada com HMAC-SHA256 e comparação constant-time, e o estado é confirmado por consulta server-to-server quando o webhook traz apenas `data.id`.
- Eventos são deduplicados por `provider + providerEventId`; apenas campos normalizados/allowlisted e o hash SHA-256 são persistidos. `pending` não libera licença e divergência de valor/moeda não marca a ordem como paga.
- O backup passou a gerar `full.sql.gz.gpg` e `schema.sql.gz.gpg` em pipeline, abortando sem `BACKUP_GPG_RECIPIENT`; nenhum SQL claro é criado no disco.
- Ainda não houve deploy nem uso de tokens reais/teste. A emissão idempotente está conectada localmente ao processamento de `paid`; a validação E2E depende da configuração sandbox.

As rotas de sandbox agora são `GET /api/v1/apps/:appSlug/payments/plans`, `POST /api/v1/apps/:appSlug/payments/orders`, `GET /api/v1/payments/orders/:publicReference` e `POST /api/v1/apps/:appSlug/payments/plans`. A criação de pedido é pública, limitada por IP e só aceita plano ativo configurado; a alteração do catálogo exige API key com escopo `write`. O `publicReference` é um identificador aleatório de alta entropia e funciona como referência de consulta do comprador.

Quando o PSP confirma `paid`, o serviço transacional bloqueia a ordem, verifica se ela já está `fulfilled`, emite a licença uma única vez, grava `licenseId` e muda a ordem para `fulfilled`. Se o webhook for repetido, a mesma licença é retornada internamente e nenhuma segunda emissão ocorre. A chave só é retornada na consulta do pedido já `fulfilled`; webhook, checkout e estados `pending` nunca expõem nem liberam a licença.

### Referências oficiais do Mercado Pago

- Webhooks e assinatura: <https://www.mercadopago.com.br/developers/pt/docs/checkout-pro-orders/resources/notifications/webhooks>
- Checkout Pro Preferences: <https://www.mercadopago.com.br/developers/en/docs/checkout-pro-preferences/overview>
- Notificações de Preferences: <https://www.mercadopago.com.br/developers/en/docs/checkout-pro-preferences/additional-content/notifications>
