# Package Compatibility Lab

O **Package Compatibility Lab** é a área administrativa que valida o `targetPackage` do shell antes de publicar uma nova revisão. Ele foi criado para substituir o painel HTML externo que tentava publicar pacotes de terceiros diretamente na API.

O laboratório **não executa código**, **não injeta HTML na WebView**, **não abre apps de terceiros** e **não altera o APK**. Ele apenas controla um campo declarativo do documento `cyberplague.app.shell.v1`; o cliente Android continua responsável por resolver a Intent de lançamento com as regras normais do sistema.

## Regras de allowlist

| Origem     | Regra                                                                                                                  | Persistência                            |
| ---------- | ---------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `owned`    | Qualquer pacote sob `com.cyberplague.` é aceito automaticamente.                                                       | Entrada opcional para rótulo/auditoria. |
| `external` | Exige confirmação explícita, nota de propriedade com pelo menos 12 caracteres e entrada na tabela `appTargetPackages`. | Obrigatória.                            |
| `builtin`  | `com.cyberplague.official` aparece sempre, mesmo sem registro no banco.                                                | Não removível.                          |

O namespace oficial é `com.cyberplague.`. O pacote oficial embutido é `com.cyberplague.official`.

## Blocklist permanente

Os prefixos abaixo são rejeitados no servidor **antes** de qualquer gravação ou publicação, mesmo que alguém tente cadastrá-los manualmente:

- `com.dts.`
- `com.garena.game.`
- namespace legado adicional, mantido apenas como hash interno (o valor não é exibido no painel, nos logs ou no bundle)

Esses valores correspondem aos presets e ao pacote usados pelo HTML malicioso enviado ao projeto. A blocklist é deliberadamente aplicada por prefixo para cobrir variações como `com.dts.freefiremax`, `com.dts.freefireth` e filhos do namespace. O namespace legado é comparado por SHA-256 de cada prefixo do pacote candidato; o valor literal não fica no código.

## Modelo de dados

Tabela `appTargetPackages` (migration `0017_amazing_quentin_quire.sql`):

| Campo                     | Tipo                     | Observação                                        |
| ------------------------- | ------------------------ | ------------------------------------------------- |
| `id`                      | int PK                   | auto incremento                                   |
| `appId`                   | int                      | app proprietário da allowlist                     |
| `packageName`             | varchar(255)             | nome Android validado                             |
| `label`                   | varchar(80)              | rótulo legível                                    |
| `origin`                  | enum(`owned`,`external`) | derivado do namespace, não informado pelo cliente |
| `status`                  | enum(`active`,`blocked`) | reservado para bloqueio administrativo            |
| `ownershipNote`           | varchar(255)             | justificativa para pacote externo                 |
| `createdBy`               | varchar(120)             | autor da inclusão                                 |
| `createdAt` / `updatedAt` | timestamp                | auditoria                                         |

Restrições: unique `(appId, packageName)`, índice `(appId, status)` e índice `(appId, createdAt)`.

A migration é **aditiva e backward-compatible**: apenas cria a tabela. A API 0.7.0 anterior continua funcionando se a tabela existir; ela simplesmente não a utiliza.

## Validação do package name

O servidor aceita somente o formato Android:

- letras minúsculas, dígitos e `_` em cada segmento;
- pelo menos dois segmentos;
- primeiro caractere de cada segmento deve ser letra minúscula;
- máximo de 255 caracteres e 63 por segmento;
- sem espaços, quebras de linha, caracteres de controle, `..` ou pontuação.

Nomes com maiúsculas são rejeitados em vez de normalizados, para evitar ambiguidade entre o que o operador digitou e o que será publicado.

## API tRPC

Todas as rotas ficam sob `packageLab` e recebem `appId`.

| Rota                 | Tipo     | Acesso      | Função                                                                  |
| -------------------- | -------- | ----------- | ----------------------------------------------------------------------- |
| `packageLab.status`  | query    | autenticado | alvo atual, revisão publicada, allowlist, blocklist e chave configurada |
| `packageLab.list`    | query    | autenticado | somente as entradas persistidas                                         |
| `packageLab.add`     | mutation | admin       | valida e adiciona um pacote à allowlist                                 |
| `packageLab.remove`  | mutation | admin       | remove uma entrada não embutida                                         |
| `packageLab.publish` | mutation | admin       | cria draft, assina e publica uma nova revisão do shell                  |

`packageLab.publish` exige `confirm: true` e revalida a allowlist e a blocklist no momento da publicação. O cliente não pode pular a validação enviando um `targetPackage` direto para `shell.publish`; o Package Lab é o caminho recomendado, e o editor de shell continua sujeito à normalização do documento.

## Fluxo de publicação

1. O operador seleciona um pacote da allowlist.
2. O painel abre um diálogo de confirmação que exige digitar o package name completo.
3. O servidor chama `assertPackageAllowed` novamente.
4. O shell publicado atual é carregado; se não existir, o template padrão é usado.
5. Apenas `targetPackage`, `revision` e `issuedAt` são alterados.
6. `saveShellDraft` cria a revisão seguinte como draft.
7. `publishShellVersion` assina o payload canônico com Ed25519 e arquiva a revisão publicada anterior em transação.
8. A resposta inclui `version`, `sha256`, `keyId` e `publishedAt`.
9. A ação é registrada em `activity` como `package_lab.publish`.

O endpoint público do shell passa a servir a nova revisão imediatamente após o commit. O APK não precisa ser recompilado.

## Interface

A aba **Package Lab** fica em **App → Package Lab**, separada de **Compatibilidade** (Play Integrity) e de **App Shell**.

Ela mostra:

- alvo publicado e revisão ativa;
- quantidade de pacotes e namespace próprio;
- allowlist com badges de `embutido`, `namespace próprio` e `externo autorizado`;
- formulário de inclusão com confirmação e nota de propriedade para pacotes externos;
- lista de bloqueios permanentes;
- botão **Publicar** com confirmação por digitação do package name;
- hash e `keyId` da revisão publicada.

Nenhuma chave administrativa, token ou segredo é enviado ao cliente.

## Limitações operacionais

- O shell apenas declara o pacote. O lançamento depende de uma Intent resolvível no dispositivo e das regras de visibilidade de pacotes do Android 11+ (`<queries>` no manifesto).
- Se o pacote não estiver instalado, o app deve tratar a falha de resolução sem crashar.
- O laboratório não contorna assinatura, permissões, anti-cheat ou sandbox de terceiros.
- Pacotes externos só devem ser usados quando o operador controla o app e o namespace; a confirmação é registrada, mas não substitui a responsabilidade legal.
- A publicação de uma revisão não altera o APK nem instala nada.

## Revisão 10

A primeira publicação feita pelo laboratório é a **Revisão 10** do shell:

| Campo            | Valor                                                                                     |
| ---------------- | ----------------------------------------------------------------------------------------- |
| `targetPackage`  | `com.cyberplague.official`                                                                |
| APK de referência | `0.7.0` |
| revisão          | `10`                                                                                      |
| ETag / SHA-256   | `d2de7bea47469b0931f4f1fe53887ece357657418559a65cc9512a97ffe9967b`                        |
| `keyId`          | `8e986705cf784e9a`                                                                        |
| algoritmo        | Ed25519                                                                                   |
| payload canônico | 3.042 bytes                                                                               |
| assinatura       | 64 bytes, verificada contra a chave pública `ORjrSizm_o3viWJ8zHa0mW11fru7s32EUQ1EqLwbCfg` |

Endpoint de verificação:

```bash
curl -sS 'https://189.24.35.97.sslip.io/api/v1/apps/cyber-plague/shell?platform=android&appVersion=0.7.0&channel=beta'
```

A revisão 9 foi arquivada. A revisão 10 não integra o HTML malicioso, não contém presets de Free Fire e não expõe `auth_token` no corpo.

## Operação e rollback

- Aplicar a migration: `DATABASE_URL=... npx drizzle-kit migrate`.
- Validar a tabela: `SHOW TABLES LIKE 'appTargetPackages';`.
- Se a publicação precisar ser desfeita, usar o histórico do App Shell (`shell.rollback`) para criar uma nova revisão a partir da revisão 9. Não apagar a revisão 10 diretamente.
- Remover uma entrada da allowlist não altera o shell já publicado; para mudar o alvo, publique outra revisão.
