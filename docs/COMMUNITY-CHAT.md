# Chat da comunidade e broadcasts

Este documento descreve o contrato usado pelo app Android v23+ para o chat da
comunidade, as denúncias e os banners de broadcast. A implementação é
server-side; o APK não contém chave de API nem lista de moderação definitiva.

## Autenticação

O cliente obtém uma sessão efêmera em `POST /api/v1/apps/:appSlug/heartbeat` e
envia o token no header `x-cyber-plague-session`. As rotas de chat exigem essa
sessão (ou uma API key com escopo `write`). O HWID bruto nunca é persistido: o
autor é um pseudônimo de 12 caracteres derivado de SHA-256.

## Endpoints

| Método | Rota | Escopo | Função |
| --- | --- | --- | --- |
| `GET` | `/api/v1/apps/:appSlug/chat/messages` | sessão/read | Lista as últimas 100 mensagens visíveis, em ordem cronológica. |
| `POST` | `/api/v1/apps/:appSlug/chat/messages` | sessão/write | Publica texto, áudio ou os dois (texto máx. 2.000 caracteres). |
| `GET` | `/api/v1/apps/:appSlug/chat/audio/:audioId` | sessão/read | Reproduz o áudio; aceita a sessão no header ou em `?session=`. |
| `POST` | `/api/v1/apps/:appSlug/chat/messages/:messageId/reports` | sessão/write | Registra uma denúncia; a mesma pessoa não denuncia duas vezes. |
| `GET` | `/api/v1/apps/:appSlug/broadcasts/poll` | sessão/read | Retorna anúncios ativos como eventos de banner. Sem anúncios, retorna `all_clear`. |
| `GET` | `/api/v1/apps/:appSlug/community/messages` | API key write | Moderação: lista mensagens, inclusive ocultas. |
| `GET` | `/api/v1/apps/:appSlug/community/reports` | API key write | Moderação: lista mensagens denunciadas. |
| `PATCH` | `/api/v1/apps/:appSlug/community/messages/:messageId` | API key write | Altera `status` para `visible` ou `hidden`. |

Exemplo de envio:

```bash
curl -X POST "$API/api/v1/apps/cyber-plague/chat/messages" \
  -H "content-type: application/json" \
  -H "x-cyber-plague-session: $SESSION" \
  -d '{"body":"Mensagem de teste"}'
```

Resposta:

```json
{
  "ok": true,
  "message": {
    "id": "msg_0123456789abcdef01234567",
    "body": "Mensagem de teste",
    "author": { "id": "83c3b83ce1bc", "name": "Operador 83C3B8" },
    "createdAt": "2026-12-06T21:54:42.000Z",
    "status": "visible",
    "reportCount": 0
  }
}
```

Mensagem somente de áudio (o `body` pode ser omitido):

```bash
curl -X POST "$API/api/v1/apps/cyber-plague/chat/messages" \
  -H "content-type: application/json" \
  -H "x-cyber-plague-session: $SESSION" \
  -d '{"audio":{"dataUrl":"data:audio/webm;base64,...","durationMs":4200}}'
```

A resposta traz `message.audio` com `id`, `mime`, `durationMs` e `size`. O
player do app usa `GET /chat/audio/:audioId?session=<token>`; o token vai na
query apenas porque o elemento `<audio>` do WebView não permite header
customizado. A rota valida a sessão do mesmo jeito e responde com
`Cache-Control: private`.

## Persistência

Para evitar uma migração nova em uma janela de deploy já sensível, as mensagens
usam a coleção genérica de conteúdo:

- coleção `community-chat` no app;
- cada mensagem é um `items` publicado com `itemKey` `msg_<24 hex>`;
- `dataJson` guarda `body`, `authorId`, `authorName`, `status` e `reports`;
- áudios ficam na coleção `community-audio` com `itemKey` `aud_<24 hex>` e
  `dataJson.base64`; a mensagem guarda somente `audioId`, `audioMime`,
  `audioDurationMs` e `audioSize`;
- nenhuma tabela nova é necessária; o schema atual já cobre a operação.

A coleção é criada sob demanda na primeira mensagem. O painel existente de
coleções/itens também pode ser usado como uma interface de moderação de
emergência, mas a rota `PATCH /community/messages/:messageId` é o caminho
recomendado.

## Moderação

- Lista conservadora de termos ofensivos em português e inglês, normalizada
  sem acentos, caixa e pontuação.
- A comparação é por palavra/frase inteira para evitar falsos positivos como
  `computador` ou `documento`.
- O servidor rejeita a mensagem com `400 bad_request` antes de gravar.
- Mensagens antigas que contenham termos bloqueados são filtradas na leitura.
- Denúncias são armazenadas no próprio item, com no máximo 50 registros por
  mensagem; denúncias duplicadas da mesma pessoa são idempotentes.
- Ocultar uma mensagem remove o item da listagem pública imediatamente.

## Broadcasts

Os broadcasts reutilizam a tabela `announcements` e a aba **Avisos** do painel.
O endpoint `broadcasts/poll` devolve os anúncios ativos no formato esperado pelo
cliente:

```json
{
  "events": [
    {
      "id": "announcement:42",
      "title": "Manutenção programada",
      "body": "O serviço ficará indisponível por 10 minutos.",
      "severity": "warning",
      "created_at": "2026-12-06T21:00:00.000Z",
      "incident_id": null,
      "action": null
    }
  ]
}
```

Quando não há anúncio ativo, o retorno é um evento `all_clear`. O cliente
processa `all_clear` mesmo que já o tenha visto, para remover um banner que
tenha ficado na tela.

## Limites e comportamento

- Corpo: 2.000 caracteres; motivo de denúncia: 500 caracteres.
- Áudio: data URL `audio/*` (webm, ogg, mp4, mpeg, wav, aac), até 1,5 MB e
  duração entre 0,5 e 60 segundos.
- Publicação: 20 mensagens/minuto por autor pseudônimo.
- Denúncias: 30/minuto por autor pseudônimo.
- Listagem pública: 100 mensagens; moderação: 200.
- Respostas usam `Cache-Control: no-store`.
- Nenhum HWID bruto, token de sessão ou chave privada é gravado no item.

## Validação

- `pnpm check`
- `pnpm test`
- `pnpm build`
- Teste manual: heartbeat → `POST /chat/messages` (texto e áudio) →
  `GET /chat/messages` → `GET /chat/audio/:id` → denúncia duplicada →
  `GET /broadcasts/poll`.

## Cliente Android — Desenho A (v28)

O cliente não persiste texto de chat. O `GET /chat/messages` continua sendo a
única fonte de verdade; o app mantém um ring buffer de 200 itens em memória
(`ChatStore`), com `Map` para deduplicação O(1).

- **Sem armazenamento**: nada de `localStorage`, `sessionStorage` ou IndexedDB
  para mensagens, autores ou broadcasts. O buffer morre com o processo.
- **Renderização por diff**: cada mensagem é um nó com `data-message-id`,
  criado uma única vez; atualizações trocam apenas o nó alterado via
  `DocumentFragment` + `requestAnimationFrame`, preservando `scrollTop`.
- **Rede**: long-poll de 25 s enquanto o chat está aberto e em foreground;
  `GET /broadcasts/poll` a cada 4 ciclos (~100 s). Em `visibilitychange` para
  background, o polling para; em erro, backoff exponencial com jitter (2–30 s).
- **TTL**: reabrir o chat em até 4 s não dispara nova requisição.
- **Privacidade**: o chat abre bloqueado (“toque para revelar”); há botão
  “Bloquear”. Após 5 minutos em background, o buffer é apagado e o chat volta
  a bloquear. `window.CyberChat.wipe()` limpa tudo em panic wipe/logout.
- **Bateria**: o gate do pacote alvo deixou de fazer polling de 1,2 s; é
  event-driven (chamada nativa no `onResume`, `focus` e `visibilitychange`).

Testes: `scripts/test-chat-store.mjs` (ring buffer) e
`scripts/test-chat-blink.py` (Chromium headless: sem blink, sem persistência,
bloqueio e wipe).
