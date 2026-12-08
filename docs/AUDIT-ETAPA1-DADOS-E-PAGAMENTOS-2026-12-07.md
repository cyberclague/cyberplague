# Cyber Plague — Auditoria da Etapa 1

**Data:** 2026-12-07  
**Escopo:** código local em `/home/ubuntu/nexo/api` e referências do app local  
**Modo:** somente leitura; nenhuma exclusão, migração ou alteração de produção foi executada.

## 1. Resumo executivo

A auditoria não encontrou implementação de Mercado Pago, Stripe, checkout Pix/cartão ou webhook financeiro no código atual. A loja existente opera em modo `manual`, `whatsapp` ou `external_link`; a API encaminha o cliente para um canal externo e ainda não confirma pagamentos automaticamente.

Também não foram encontrados campos de cartão, CVV, CVC, número de cartão ou dados bancários persistidos no schema revisado. Isso é positivo: o primeiro fluxo de PSP deve continuar usando checkout hospedado/tokenização oficial, sem que dados de pagamento atravessem ou sejam armazenados pela API do Cyber Plague.

O principal achado de alto risco está no modelo atual de licenças: a tabela `licenses` guarda `keyHash` **e** `keyCiphertext`, e o serviço possui rotinas para descriptografar a chave. As rotas administrativas permitem revelar chaves para administradores e a criação retorna as chaves em claro uma vez. Isso é funcional para a loja atual, mas não atende ao modelo mais forte definido para a nova arquitetura: uma base comprometida não deve entregar todas as chaves reutilizáveis.

Outro achado importante é o backup: `deploy/scripts/backup.sh` gera dump completo do banco (`full.sql.gz`). Esse arquivo precisa ser tratado como ativo crítico, criptografado antes de sair da máquina e armazenado fora da VPS com retenção e acesso separados.

## 2. Limitações da auditoria

- A auditoria foi feita no workspace local.
- Não houve acesso à VPS, ao banco de produção, ao painel do PSP ou a logs reais.
- Não é possível concluir, a partir deste relatório, se dados históricos sensíveis existem no banco de produção.
- Arquivos de teste, documentação, dependências e artefatos históricos podem conter palavras ou valores de exemplo; eles foram separados dos achados de runtime sempre que possível.
- Nenhuma limpeza destrutiva deve ser feita com base apenas neste relatório.

## 3. Evidências principais

### 3.1 Pagamentos

- `shared/store.ts` define os modos atuais `external_link`, `whatsapp` e `manual`.
- `server/lib/store.ts` valida apenas URL externa e configuração de atendimento.
- `server/routers/store.ts` administra a configuração da loja, mas não cria pagamentos.
- Não existe adaptador `mercadopago`, `stripe`, `pagar.me` ou `asaas`.
- Não existe rota de webhook financeiro.
- Não existe tabela de pedidos, eventos de pagamento ou conciliação.
- A interface atual orienta o cliente a falar com a operação ou concluir o pagamento em um checkout externo.

**Conclusão:** a integração PSP ainda não começou; a arquitetura pode ser introduzida sem manter compatibilidade com um fluxo financeiro automático anterior.

### 3.2 Dados de pagamento

Na varredura de schema e runtime não foram encontrados campos ou rotinas para:

- PAN/número de cartão;
- CVV/CVC;
- validade de cartão;
- dados bancários completos;
- token de cartão de PSP;
- payload bruto persistido de webhook.

Termos como `pix` aparecem em filtros de PII/conteúdo e no texto da loja, não como estrutura de recebíveis.

**Conclusão:** não há evidência local de armazenamento de cartão, mas a integração futura deve impor um bloqueio explícito contra persistir payload bruto de PSP.

### 3.3 Licenças

A tabela `licenses` contém:

- `keyHash` — lookup por hash SHA-256;
- `keyCiphertext` — cópia reversível cifrada;
- `keyPreview` — prefixo/sufixo para identificação;
- plano, duração, status e limite de dispositivos.

`server/lib/licensing.ts`:

- gera chaves criptograficamente aleatórias;
- usa hash para ativação;
- cifra a chave com uma chave derivada de `CYBER_PLAGUE_MASTER_KEY`;
- descriptografa a chave em listagem/administração;
- mantém a chave em memória durante a resposta administrativa.

`server/routers/licenses.ts`:

- `list` revela a chave quando `ctx.user.role === "admin"`;
- `get` também revela para admin;
- `create` devolve as chaves recém-geradas em claro;
- `update` devolve a licença com chave para o chamador administrativo.

**Risco:** compromisso de uma conta administrativa, do processo da API, do banco junto com a chave-mestra ou de um backup com a configuração pode permitir recuperar muitas chaves comerciais.

### 3.4 Segredos de aplicação

O ambiente de produção documentado contém uma chave-mestra comum para:

- descriptografar `runtimeSecrets`/vault;
- proteger chaves de licença;
- derivar outros segredos quando overrides não são fornecidos;
- participar de identidade de dispositivo em funções do servidor.

`runtimeSecrets` está cifrado em repouso com AES-GCM, o que é melhor que texto claro, mas a chave-mestra continua sendo um ponto de concentração. O próximo passo deve separar finalidades e mover material de alto impacto para KMS/HSM ou serviço de segredo externo.

### 3.5 Backups

`deploy/scripts/backup.sh`:

1. carrega o arquivo de ambiente;
2. executa dump completo do banco;
3. compacta o dump;
4. gera dump do schema;
5. empacota arquivos de configuração;
6. cria checksums.

O script não implementa criptografia do backup, upload para armazenamento imutável, controle de retenção ou separação de credenciais. Checksums garantem integridade acidental, mas não confidencialidade nem proteção contra um administrador comprometido.

## 4. Matriz de dados

| Ativo/dado | Local atual | Classificação | Estado encontrado | Ação recomendada | Prioridade |
|---|---|---|---|---|---|
| Número de cartão/PAN | Não localizado | Altamente sensível | Não há campo/runtime identificado | Nunca aceitar na API; checkout hospedado/tokenização | P0 |
| CVV/CVC | Não localizado | Altamente sensível | Não localizado | Nunca persistir ou logar | P0 |
| Token de pagamento | Não implementado | Secreto de PSP | Ausente | Guardar somente em cofre/KMS; escopo mínimo | P0 |
| Payload bruto de webhook | Não implementado | Sensível | Ausente | Não persistir bruto; guardar hash + campos normalizados | P0 |
| `licenses.keyHash` | Banco `licenses` | Confidencial | Usado para ativação | Manter; considerar HMAC com segredo de finalidade | P1 |
| `licenses.keyCiphertext` | Banco `licenses` | Altamente sensível | Reversível com master key | Migrar gradualmente para hash-only; bloquear revelação em massa | P0 |
| `licenses.keyPreview` | Banco `licenses` | Baixo/médio | Prefixo/sufixo da chave | Manter mascarado; evitar material suficiente para enumeração | P2 |
| HWID normalizado/hash | `licenseDevices` | Dados de dispositivo | Raw HWID não é persistido nessa tabela | Manter minimizado; política de retenção | P1 |
| `runtimeSecrets.ciphertext` | Banco `runtimeSecrets` | Altamente sensível | AES-GCM em repouso | Mover master/unwrap para KMS; auditoria de leitura | P0 |
| `CYBER_PLAGUE_MASTER_KEY` | Ambiente da API | Crítico | Ponto de concentração | Separar por finalidade e rotacionar | P0 |
| Dump `full.sql.gz` | Diretório definido pelo operador | Crítico | Gerado sem criptografia no script | Criptografar, enviar para cofre externo, retenção imutável | P0 |
| Logs de atividade | Tabela `activity` | Confidencial | Metadados de mutações | Proibir segredos/payloads; exportar cópia append-only | P1 |
| Preço dos planos | Configuração da loja | Operacional | Configurável no painel | Mover para catálogo de planos versionado | P1 |
| Status de pagamento | Ainda não existe | Financeiro | Ausente | Normalizar em `pending/paid/failed/refunded/chargeback/cancelled` | P0 |

## 5. Decisão de higienização

Não apagar `keyCiphertext` imediatamente: isso quebraria o fluxo atual e poderia inutilizar licenças já emitidas. A migração deve ser em fases:

1. **Freeze de exposição:** remover listagem/revelação em massa e registrar toda tentativa de reveal.
2. **Novo issuance mode:** novas licenças são hash-only por padrão; a chave é exibida somente na resposta de criação, sem caminho posterior de recuperação.
3. **Migração controlada:** licenças antigas recebem estado `legacy_recoverable`; somente uma operação administrativa offline e auditada poderá converter/reemitir.
4. **Reemissão:** emitir nova chave para o cliente, revogar a antiga e preservar apenas vínculo de migração.
5. **Remoção:** depois da janela definida, remover `keyCiphertext` legado e rotacionar o material criptográfico.

A etapa 1 não executa nenhuma dessas ações; ela apenas documenta a decisão e o risco.

## 6. Plano de implementação P0/P1

### P0 — antes de qualquer pagamento real

- Criar contrato interno de pagamento sem dados de cartão.
- Adicionar limite de tamanho e allowlist de campos no webhook.
- Implementar idempotência por `provider_event_id`.
- Criar armazenamento de eventos normalizados, não do payload bruto.
- Separar `payment_orders` de `payment_events`.
- Fazer com que licença só seja emitida após confirmação do PSP.
- Bloquear emissão para `pending`.
- Revogar/suspender licença em `chargeback`.
- Remover revelação de licenças da listagem geral.
- Definir estratégia de backup criptografado externo.

### P1 — endurecimento da base atual

- Migrar chaves novas para hash-only.
- Separar `LICENSE_LOOKUP_SECRET`, `DEVICE_HASH_SECRET` e segredo de vault.
- Colocar os segredos em KMS/cofre, não em arquivo de aplicação.
- Criar usuário de banco restrito para runtime.
- Criar usuário separado para migração/backup.
- Criar retenção e exportação de auditoria fora da VPS.
- Definir catálogo de planos com 1, 7, 16 e 30 dias e preço versionado.

## 7. Resultado da Etapa 1

A plataforma está em boa posição para começar a integração do Mercado Pago porque não há legado de cartão no runtime identificado. Porém, antes de produção, a recuperação administrativa de chaves e o tratamento de backups precisam ser reduzidos. O próximo artefato recomendado é a implementação do contrato modular de pagamentos em sandbox, com Mercado Pago como primeiro adaptador e Stripe como segundo adaptador compatível.
