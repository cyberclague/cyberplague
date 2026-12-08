/**
 * Tradução das mensagens públicas da API para PT-BR.
 *
 * Os códigos (`forbidden`, `license_expired`, `http_403` etc.) continuam
 * estáveis e em inglês: são contrato de máquina. Apenas a mensagem legível
 * exibida no painel, no SDK ou em um toast é localizada.
 */
const EXACT_MESSAGES: Record<string, string> = {
  "An unexpected error occurred": "Ocorreu um erro inesperado. Tente novamente.",
  "Unexpected server error": "Ocorreu um erro inesperado. Tente novamente.",
  "Unknown error": "Erro desconhecido.",
  "Database unavailable": "Banco de dados indisponível.",
  "Database is not available": "Banco de dados indisponível.",
  "Invalid or missing API key": "Chave de API inválida ou ausente.",
  "This key does not grant the required scope": "Esta chave não possui o escopo necessário.",
  "Resource not found": "Recurso não encontrado.",
  "Resource is no longer available": "Este recurso não está mais disponível.",
  "Too many requests": "Muitas requisições. Aguarde e tente novamente.",
  "Request body is not valid JSON": "O corpo da requisição não contém JSON válido.",
  "This device is banned": "Este dispositivo está banido.",
  "Invalid license key": "Chave de licença inválida.",
  "A license key is required for this app": "É necessário informar uma chave de licença para este aplicativo.",
  "license key is required": "A chave de licença é obrigatória.",
  "key is required": "A chave é obrigatória.",
  "hwid is required": "O HWID é obrigatório.",
  "A valid hwid is required": "Informe um HWID válido.",
  "This license is blocked": "Esta licença está bloqueada.",
  "This license was revoked": "Esta licença foi revogada.",
  "This license has expired": "Esta licença expirou.",
  "This device is not activated for the license": "Este dispositivo não está ativado para esta licença.",
  "This device is blocked": "Este dispositivo está bloqueado.",
  "This device was revoked": "Este dispositivo foi revogado.",
  "CYBER_PLAGUE_MASTER_KEY is required to store and reveal license keys.":
    "A CYBER_PLAGUE_MASTER_KEY é necessária para armazenar e exibir chaves de licença.",
  "CYBER_PLAGUE_MASTER_KEY is not configured.": "A CYBER_PLAGUE_MASTER_KEY não está configurada.",
  "Shadow State is disabled for this app": "O Shadow State está desativado para este aplicativo.",
  "Shield session expired": "A sessão do Shield expirou.",
  "This Shield session has been blocked": "Esta sessão do Shield foi bloqueada.",
  "Invalid Shield response envelope": "Envelope de resposta do Shield inválido.",
  "Challenge was already used": "Este desafio já foi utilizado.",
  "Challenge expired": "O desafio expirou.",
  "Challenge proof did not match": "A prova do desafio não confere.",
  "Integrity signals exceeded the allowed risk": "Os sinais de integridade excederam o risco permitido.",
  "Module not found": "Módulo não encontrado.",
  "Invalid polymorphic envelope": "Envelope polimórfico inválido.",
  "attestation failed": "Falha na atestação de hardware.",
  "attestation signature is invalid": "A assinatura da atestação é inválida.",
  "attestation timestamp outside the accepted window":
    "O horário da atestação está fora da janela aceita.",
  "hardware attestation challenge mismatch": "O desafio da atestação de hardware não confere.",
  "apk certificate pin mismatch": "O certificado do APK não corresponde ao pin configurado.",
  "app slug mismatch": "O identificador do aplicativo não corresponde ao esperado.",
  "certificate expired": "O certificado expirou.",
  "certificate is not valid yet": "O certificado ainda não é válido.",
  "certificate chain is missing": "A cadeia de certificados está ausente.",
  "certificate chain does not terminate at a trusted root":
    "A cadeia de certificados não termina em uma raiz confiável.",
  "signature is missing or truncated": "A assinatura está ausente ou truncada.",
  "device hash mismatch": "O hash do dispositivo não confere.",
  "Hotfix values must be a JSON object": "Os valores do hotfix devem ser um objeto JSON.",
  "Hotfix values cannot be empty": "Os valores do hotfix não podem estar vazios.",
  "Hotfix values contain a forbidden key": "Os valores do hotfix contêm uma chave proibida.",
  "Hotfix payload must be a JSON object": "O payload do hotfix deve ser um objeto JSON.",
  "Hotfix payload version must be a positive integer":
    "A versão do payload do hotfix deve ser um número inteiro positivo.",
  "Hotfix payload meta exceeds 4096 bytes": "Os metadados do payload do hotfix excedem 4096 bytes.",
  "The hotfix program must return a JSON object of values":
    "O programa de hotfix deve retornar um objeto JSON de valores.",
  "Invalid NXHOT1 envelope": "Envelope NXHOT1 inválido.",
  "Unsupported NXHOT1 version": "Versão NXHOT1 não suportada.",
  "Invalid NXHOT1 header length": "Tamanho do cabeçalho NXHOT1 inválido.",
  "Hotfix envelope authentication failed": "Falha na autenticação do envelope de hotfix.",
  "Hotfix bundle not found": "Bundle de hotfix não encontrado.",
  "Hotfix bundle not found for this app": "Bundle de hotfix não encontrado para este aplicativo.",
  "The requested hotfix bundle is not published for this app":
    "O bundle de hotfix solicitado não está publicado para este aplicativo.",
  "Invalid channel": "Canal inválido.",
  "Invalid platform": "Plataforma inválida.",
  "Invalid program key": "Chave de programa inválida.",
  "This program is disabled": "Este programa está desativado.",
  "CyberPlague VM is disabled for this app": "A VM CyberPlague está desativada para este aplicativo.",
  "Off-process jobs are disabled for this app":
    "Os jobs fora do processo estão desativados para este aplicativo.",
  "Job payload exceeds the size limit": "O payload do job excede o limite de tamanho.",
  "Job not found": "Job não encontrado.",
  "App not found": "Aplicativo não encontrado.",
  "Asset not found": "Asset não encontrado.",
  "Collection not found": "Coleção não encontrada.",
  "Config not found": "Configuração não encontrada.",
  "Release not found": "Release não encontrada.",
  "Version not found": "Versão não encontrada.",
  "User not found": "Usuário não encontrado.",
  "Item not found": "Item não encontrado.",
  "Library not found": "Biblioteca não encontrada.",
  "Key not found": "Chave não encontrada.",
  "Challenge not found": "Desafio não encontrado.",
  "Bundle version must be a positive integer":
    "A versão do bundle deve ser um número inteiro positivo.",
  "Archive the bundle before deleting it": "Arquive o bundle antes de excluí-lo.",
  "Attestation challenge was already used": "O desafio de atestação já foi utilizado.",
  "Constant JSON is too large": "O JSON da constante é muito grande.",
  "Constant string is too large": "A string da constante é muito grande.",
  "Constant value must be a boolean": "O valor da constante deve ser booleano.",
  "Constant value must be a finite number": "O valor da constante deve ser um número finito.",
  "Constant value must be a string": "O valor da constante deve ser uma string.",
  "Constant value must be valid JSON": "O valor da constante deve ser JSON válido.",
  "Contract patch was not created": "O patch de contrato não foi criado.",
  "Could not derive an asset key; supply key explicitly":
    "Não foi possível derivar a chave do asset; informe a chave explicitamente.",
  "Device limit reached; increase maxDevices before reactivating this device":
    "O limite de dispositivos foi atingido; aumente maxDevices antes de reativar este dispositivo.",
  "Endpoint discovery is disabled": "A descoberta de endpoints está desativada.",
  "Engine hook bundles cannot use a server-side VM program":
    "Bundles de engine hooks não podem usar um programa de VM no servidor.",
  "Envelope belongs to another module": "O envelope pertence a outro módulo.",
  "Every region needs a name": "Cada região precisa de um nome.",
  "HWID is required for this Shield session": "O HWID é obrigatório para esta sessão do Shield.",
  "Heartbeat session does not match this HWID":
    "A sessão de heartbeat não corresponde a este HWID.",
  "Hotfix key must be 32 bytes": "A chave do hotfix deve ter 32 bytes.",
  "Input schema is too large": "O schema de entrada é muito grande.",
  "Invalid constant type": "Tipo de constante inválido.",
  "Invalid date": "Data inválida.",
  "Invalid module base64": "Base64 do módulo inválido.",
  "Invalid polymorphic block layout": "Layout de blocos polimórficos inválido.",
  "Invalid polymorphic block permutation": "Permutação de blocos polimórficos inválida.",
  "Invalid polymorphic header": "Cabeçalho polimórfico inválido.",
  "Invalid polymorphic padding": "Padding polimórfico inválido.",
  "Capability key is required": "O ID da capacidade é obrigatório.",
  "Capability key must be 80 characters or fewer":
    "O ID da capacidade deve ter no máximo 80 caracteres.",
  "Capability key must be a lowercase identifier":
    "O ID da capacidade deve ser um identificador em minúsculas.",
  "Capability name is too long": "O nome da capacidade é muito longo.",
  "Capability description is too long": "A descrição da capacidade é muito longa.",
  "Capability category is invalid": "A categoria da capacidade é inválida.",
  "Capability ABI version is invalid": "A versão de ABI da capacidade é inválida.",
  "Capability platform list is invalid": "A lista de plataformas da capacidade é inválida.",
  "Capability minimum app version is invalid":
    "A versão mínima do app para a capacidade é inválida.",
  "Capability maximum app version is invalid":
    "A versão máxima do app para a capacidade é inválida.",
  "Capability version range is invalid":
    "A faixa de versões da capacidade é inválida.",
  "Capability params schema must be a JSON object":
    "O schema de parâmetros da capacidade deve ser um objeto JSON.",
  "Capability metadata must be a JSON object":
    "Os metadados da capacidade devem ser um objeto JSON.",
  "Capability JSON contains a forbidden key":
    "O JSON da capacidade contém uma chave proibida.",
  "Capability JSON is not valid": "O JSON da capacidade não é válido.",
  "Capability params schema is too large":
    "O schema de parâmetros da capacidade é muito grande.",
  "Capability metadata is too large": "Os metadados da capacidade são muito grandes.",
  "Capability fallback is not valid JSON": "O fallback da capacidade não é JSON válido.",
  "Capability fallback is too large": "O fallback da capacidade é muito grande.",
  "Capability not found": "Capacidade não encontrada.",
  "Capability status is invalid": "O status da capacidade é inválido.",
  "Capability event status is invalid": "O status do evento de capacidade é inválido.",
  "Invalid protected payload envelope": "Envelope de payload protegido inválido.",
  "Invalid runtime map key": "Chave do mapa de runtime inválida.",
  "Invalid snapshot id": "ID do snapshot inválido.",
  "Item key must be 120 characters or fewer":
    "A chave do item deve ter no máximo 120 caracteres.",
  "Link download limit reached": "O limite de downloads do link foi atingido.",
  "Link expired": "O link expirou.",
  "Link is no longer available": "O link não está mais disponível.",
  "Link revoked": "O link foi revogado.",
  "Module source is outside the allowed size range":
    "O código do módulo está fora do intervalo de tamanho permitido.",
  "No baseline snapshot is available for this device":
    "Não há snapshot de baseline disponível para este dispositivo.",
  "No engine hook bundle is published for this app":
    "Nenhum bundle de engine hooks está publicado para este aplicativo.",
  "No runtime map is available for this version":
    "Não há mapa de runtime disponível para esta versão.",
  "Only pending schedules can run now": "Apenas agendamentos pendentes podem ser executados agora.",
  "Play Integrity response has no tokenPayloadExternal":
    "A resposta da Play Integrity não contém tokenPayloadExternal.",
  "Polymorphic payload checksum mismatch": "O checksum do payload polimórfico não confere.",
  "Protection policy unavailable": "Política de proteção indisponível.",
  "Published bundles are immutable; create a new version instead":
    "Bundles publicados são imutáveis; crie uma nova versão.",
  "Runtime map fields are required": "Os campos do mapa de runtime são obrigatórios.",
  "Runtime map must be a JSON object": "O mapa de runtime deve ser um objeto JSON.",
  "Runtime session does not match this HWID": "A sessão de runtime não corresponde a este HWID.",
  "Secret is too large": "O segredo é muito grande.",
  "Secret value is required on create": "O valor do segredo é obrigatório na criação.",
  "Set a future expiresAt before reactivating an expired license":
    "Defina uma data futura em expiresAt antes de reativar uma licença expirada.",
  "Shield session does not match this HWID": "A sessão do Shield não corresponde a este HWID.",
  "Storage config missing: set MANUS_API_URL and MANUS_API_KEY":
    "Configuração de armazenamento ausente: defina MANUS_API_URL e MANUS_API_KEY.",
  "Storage did not return a download URL":
    "O armazenamento não retornou uma URL de download.",
  "Stored module failed its integrity check": "O módulo armazenado falhou na verificação de integridade.",
  "Stored module source is invalid": "O código do módulo armazenado é inválido.",
  "Temporary links are disabled while Shield is active":
    "Links temporários estão desativados enquanto o Shield está ativo.",
  "The runtime session is not bound to this HWID":
    "A sessão de runtime não está vinculada a este HWID.",
  "This API key belongs to a different app": "Esta chave de API pertence a outro aplicativo.",
  "This app is private; supply an API key or a Shield session":
    "Este aplicativo é privado; informe uma chave de API ou uma sessão do Shield.",
  "This asset is restricted to another audience group":
    "Este asset está restrito a outro grupo de audiência.",
  "This endpoint requires a write API key or a Shield session":
    "Este endpoint exige uma chave de API de escrita ou uma sessão do Shield.",
  "This module is disabled": "Este módulo está desativado.",
  "This snapshot belongs to another device": "Este snapshot pertence a outro dispositivo.",
  "Truncated polymorphic body": "Corpo polimórfico truncado.",
  "Truncated polymorphic header": "Cabeçalho polimórfico truncado.",
  "Unable to decrypt polymorphic payload": "Não foi possível descriptografar o payload polimórfico.",
  "Unable to decrypt this secret; check the vault master key":
    "Não foi possível descriptografar este segredo; verifique a chave mestra do cofre.",
  "Unable to decrypt this shadow snapshot; check the vault master key":
    "Não foi possível descriptografar este snapshot do Shadow; verifique a chave mestra do cofre.",
  "User openId is required for upsert": "O openId do usuário é obrigatório para o upsert.",
  "Vault master key is not configured. Set CYBER_PLAGUE_MASTER_KEY or CYBER_PLAGUE_VAULT_MASTER_KEY in the server environment.":
    "A chave mestra do cofre não está configurada. Defina CYBER_PLAGUE_MASTER_KEY ou CYBER_PLAGUE_VAULT_MASTER_KEY no ambiente do servidor.",
  "challenge nonce mismatch": "O nonce do desafio não confere.",
  "invalid KeyDescription": "KeyDescription inválido.",
  "invalid delivery id": "ID de entrega inválido.",
  "invalid patch event subject": "Assunto do evento de patch inválido.",
  "invalid patch id": "ID do patch inválido.",
  "subject mismatch": "O assunto não confere.",
  "asset exceeds the chunking limit": "O asset excede o limite de fragmentação.",
  "asset would exceed the maximum number of chunks":
    "O asset excederia o número máximo de chunks.",
  "asset_grant_required": "É necessário um grant de asset para esta operação.",
  "attestation payload packageName is invalid":
    "O packageName do payload de atestação é inválido.",
  "base64 payload is empty": "O payload base64 está vazio.",
  "callback path must start with /api/scheduled/":
    "O caminho de callback deve começar com /api/scheduled/.",
  "challenge_expired": "O desafio expirou.",
  "challenge_failed": "A validação do desafio falhou.",
  "hardware_attestation_failed": "Falha na atestação de hardware.",
  "integrity_blocked": "A integridade do dispositivo foi bloqueada.",
  "session_blocked": "A sessão foi bloqueada.",
  "signing_unavailable": "Assinatura indisponível.",
  "license_key_unavailable": "Recurso de licença indisponível.",
  "rate_limited": "Muitas requisições. Aguarde e tente novamente.",
  "bad_request": "Requisição inválida.",
  "unauthorized": "Não autorizado.",
  "forbidden": "Acesso negado.",
  "not_found": "Recurso não encontrado.",
  "conflict": "Conflito de estado.",
  "gone": "Recurso não disponível.",
  "unknown error": "Erro desconhecido.",
  "files is limited to 2000 entries": "A lista de arquivos é limitada a 2000 entradas.",
  "each component must be an object": "Cada componente deve ser um objeto.",
  "component key is invalid": "A chave do componente é inválida.",
  "engine hooks accepts at most 24 keys": "Engine hooks aceitam no máximo 24 chaves.",
  "engine hooks cannot be empty": "Engine hooks não podem estar vazios.",
  "engine hooks must be a JSON object": "Engine hooks devem ser um objeto JSON.",
  "feature key must be a lowercase identifier":
    "A chave da feature deve ser um identificador em minúsculas.",
  "metadata exceeds 4096 bytes": "Os metadados excedem 4096 bytes.",
  "only one set_contract operation is allowed":
    "Apenas uma operação set_contract é permitida.",
  "operations are required when creating a compatibility patch":
    "As operações são obrigatórias ao criar um patch de compatibilidade.",
  "operations exceed the maximum canonical payload size":
    "As operações excedem o tamanho máximo do payload canônico.",
  "outputSchema requires both name and schema":
    "outputSchema exige name e schema.",
  "responseFormat json_schema requires a defined schema object":
    "responseFormat json_schema exige um objeto de schema definido.",
  "set_contract version must match targetContract":
    "A versão de set_contract deve corresponder a targetContract.",
  "set_header name is invalid or reserved": "O nome do set_header é inválido ou reservado.",
  "set_header value is invalid or too large": "O valor do set_header é inválido ou muito grande.",
  "shim config array has too many entries": "O array de configuração do shim tem entradas demais.",
  "shim config exceeds the maximum JSON depth":
    "A configuração do shim excede a profundidade máxima de JSON.",
  "shim config must contain only JSON values":
    "A configuração do shim deve conter apenas valores JSON.",
  "shim config numbers must be finite and reasonably sized":
    "Os números da configuração do shim devem ser finitos e ter tamanho razoável.",
  "shim config object has too many keys": "O objeto de configuração do shim tem chaves demais.",
  "shim config string exceeds the maximum size":
    "A string da configuração do shim excede o tamanho máximo.",
  "totalSize is smaller than the field layout":
    "O totalSize é menor que o layout dos campos.",
  "x-cyber-plague-delivery is required for the chunked manifest":
    "O header x-cyber-plague-delivery é obrigatório para o manifesto fragmentado.",
  "alias_path from and to must differ": "Os caminhos from e to de alias_path devem ser diferentes.",
  "alias_path wildcard must be a trailing /*":
    "O wildcard de alias_path deve ser um /* no final.",
  "alias_path wildcard target must also end with /*":
    "O destino do wildcard de alias_path também deve terminar com /*.",
  "map_field direction must be request, response or both":
    "A direção de map_field deve ser request, response ou both.",
  "map_field paths must differ": "Os caminhos de map_field devem ser diferentes.",
  "minAppVersion cannot be greater than maxAppVersion":
    "minAppVersion não pode ser maior que maxAppVersion.",
  "minValue must be lower than maxValue": "minValue deve ser menor que maxValue.",
  "startsAt must be before endsAt": "startsAt deve ser anterior a endsAt.",
  "baseValue must be inside the min/max range":
    "baseValue deve estar dentro do intervalo mínimo/máximo.",
  "durationDays must be null (lifetime) or an integer between 1 and 3650":
    "durationDays deve ser null (vitalício) ou um número inteiro entre 1 e 3650.",
  "maxDevices must be an integer between 1 and 10000":
    "maxDevices deve ser um número inteiro entre 1 e 10000.",
  "name must be 1-80 characters using letters, numbers, dot, dash or underscore":
    "name deve ter de 1 a 80 caracteres usando letras, números, ponto, hífen ou sublinhado.",
  "version must be a build identifier (letters, numbers, . _ + -)":
    "version deve ser um identificador de build (letras, números, . _ + -).",
  "runAt must be a valid date": "runAt deve ser uma data válida.",
  "selfDestructMode must be quarantine or purge":
    "selfDestructMode deve ser quarantine ou purge.",
  "splashBackgroundColor must be a hex color such as #0B0F14":
    "splashBackgroundColor deve ser uma cor hexadecimal como #0B0F14.",
  "packageName must be a valid Android application id":
    "packageName deve ser um ID de aplicativo Android válido.",
  "platform must be any or a lowercase platform identifier":
    "platform deve ser any ou um identificador de plataforma em minúsculas.",
  "channel must be a lowercase channel identifier":
    "channel deve ser um identificador de canal em minúsculas.",
  "files must be an array": "files deve ser um array.",
  "components must be an array": "components deve ser um array.",
  "operations must be an array": "operations deve ser um array.",
  "operations must be a non-empty array": "operations deve ser um array não vazio.",
  "payload must be a JSON object": "payload deve ser um objeto JSON.",
  "status must be applied, failed or rejected":
    "status deve ser applied, failed ou rejected.",
  "status must be draft, published or archived":
    "status deve ser draft, published ou archived.",
  "type must be asset_verify or vm": "type deve ser asset_verify ou vm.",
  "sha256 must be 64 hexadecimal characters":
    "sha256 deve ter 64 caracteres hexadecimais.",
  "stateHash must be a 64-character sha256 hex string":
    "stateHash deve ser um hash SHA-256 de 64 caracteres.",
  "apkCertSha256 must be a 64-character SHA-256 hex string":
    "apkCertSha256 deve ser um hash SHA-256 de 64 caracteres.",
  "apkCertSha256 must be a 64-character sha256 hex string":
    "apkCertSha256 deve ser um hash SHA-256 de 64 caracteres.",
  "apkSha256 must be a 64-character sha256 hex string":
    "apkSha256 deve ser um hash SHA-256 de 64 caracteres.",
  "deviceHash must be a 64-character sha256 hex string":
    "deviceHash deve ser um hash SHA-256 de 64 caracteres.",
  "bundleId must be a positive integer": "bundleId deve ser um número inteiro positivo.",
  "id must be an integer": "id deve ser um número inteiro.",
  "latencyMs must be a non-negative number": "latencyMs deve ser um número não negativo.",
  "totalBytes must be a non-negative safe integer":
    "totalBytes deve ser um número inteiro seguro não negativo.",
  "packageName is invalid": "packageName é inválido.",
  "platform is invalid": "platform é inválido.",
  "playIntegrityToken is invalid": "playIntegrityToken é inválido.",
  "challengeId is invalid": "challengeId é inválido.",
  "DER children do not fill container": "Os filhos DER não preenchem o contêiner.",
  "DER tag too large": "A tag DER é muito grande.",
  "Forge returned empty presign URL":
    "O serviço de armazenamento retornou uma URL de upload vazia.",
  "Google Maps proxy credentials missing: set MANUS_API_URL and MANUS_API_KEY":
    "Credenciais do proxy do Google Maps ausentes: defina MANUS_API_URL e MANUS_API_KEY.",
  "Image service did not return an image": "O serviço de imagem não retornou uma imagem.",
  "Image service returned no downloadable bytes":
    "O serviço de imagem não retornou bytes para download.",
  "Job failed": "O job falhou.",
  "KeyDescription challenge missing": "O desafio do KeyDescription está ausente.",
  "KeyDescription rootOfTrust missing": "O rootOfTrust do KeyDescription está ausente.",
  "LLM request failed after exhausting retries":
    "A requisição ao modelo falhou após esgotar as tentativas.",
  "attestation_challenge_expired": "O desafio de atestação expirou.",
  "tool_choice 'required' needs a single tool or specify the tool name explicitly":
    "tool_choice 'required' exige uma única ferramenta ou o nome explícito da ferramenta.",
  "tool_choice 'required' was provided but no tools were configured":
    "tool_choice 'required' foi informado, mas nenhuma ferramenta foi configurada.",
  "truncated DER length": "Comprimento DER truncado.",
  "truncated DER node": "Nó DER truncado.",
  "truncated DER tag": "Tag DER truncada.",
  "Please login (10001)": "Faça login para continuar. (10001)",
  "You do not have required permission (10002)":
    "Você não tem permissão para esta ação. (10002)",
};

function localizeValue(value: string): string {
  const replacements: Array<[RegExp, string]> = [
    [/^a 64-character (?:SHA-256|sha256) hex string$/i, "um hash SHA-256 de 64 caracteres"],
    [/^a positive integer$/i, "um número inteiro positivo"],
    [/^a non-negative safe integer$/i, "um número inteiro seguro não negativo"],
    [/^a non-negative number$/i, "um número não negativo"],
    [/^a finite number$/i, "um número finito"],
    [/^a boolean$/i, "um booleano"],
    [/^a string$/i, "uma string"],
    [/^an integer between (.+) and (.+)$/i, "um número inteiro entre $1 e $2"],
    [/^an integer$/i, "um número inteiro"],
    [/^a JSON object$/i, "um objeto JSON"],
    [/^a non-empty array$/i, "um array não vazio"],
    [/^an array$/i, "um array"],
    [/^a valid date$/i, "uma data válida"],
    [/^valid JSON$/i, "JSON válido"],
    [/^a valid Android application id$/i, "um ID de aplicativo Android válido"],
    [/^a lowercase channel identifier$/i, "um identificador de canal em minúsculas"],
    [/^a lowercase identifier$/i, "um identificador em minúsculas"],
    [
      /^a build identifier \(letters, numbers, \. _ \+ -\)$/i,
      "um identificador de build (letras, números, . _ + -)",
    ],
    [/^a hex color such as (#[A-Fa-f0-9]+)$/i, "uma cor hexadecimal como $1"],
    [/^inside the min\/max range$/i, "dentro do intervalo mínimo/máximo"],
    [/^quarantine or purge$/i, "quarantine ou purge"],
    [/^request, response or both$/i, "request, response ou both"],
    [/^operational, maintenance or degraded$/i, "operational, maintenance ou degraded"],
    [/^applied, failed or rejected$/i, "applied, failed ou rejected"],
    [/^draft, published or archived$/i, "draft, published ou archived"],
    [/^asset_verify or vm$/i, "asset_verify ou vm"],
    [
      /^any or a lowercase platform identifier$/i,
      "any ou um identificador de plataforma em minúsculas",
    ],
    [
      /^1-80 characters using letters, numbers, dot, dash or underscore$/i,
      "1 a 80 caracteres usando letras, números, ponto, hífen ou sublinhado",
    ],
    [/^64 hexadecimal characters$/i, "64 caracteres hexadecimais"],
    [/^a trailing \/\*$/i, "um /* no final"],
    [
      /^null \(lifetime\) or an integer between (.+) and (.+)$/i,
      "null (vitalício) ou um número inteiro entre $1 e $2",
    ],
  ];
  for (const [pattern, replacement] of replacements) {
    if (pattern.test(value)) return value.replace(pattern, replacement);
  }
  return value;
}

const RULES: Array<{ pattern: RegExp; translate: (match: RegExpExecArray) => string }> = [
  {
    pattern: /^App "(.+)" not found\.?$/i,
    translate: match => `Aplicativo "${match[1]}" não encontrado.`,
  },
  {
    pattern: /^Asset "(.+)" not found\.?$/i,
    translate: match => `Asset "${match[1]}" não encontrado.`,
  },
  {
    pattern: /^Collection "(.+)" not found\.?$/i,
    translate: match => `Coleção "${match[1]}" não encontrada.`,
  },
  {
    pattern: /^Group "(.+)" not found\.?$/i,
    translate: match => `Grupo "${match[1]}" não encontrado.`,
  },
  {
    pattern: /^Program "(.+)" not found\.?$/i,
    translate: match => `Programa "${match[1]}" não encontrado.`,
  },
  {
    pattern: /^Module "(.+)" not found\.?$/i,
    translate: match => `Módulo "${match[1]}" não encontrado.`,
  },
  {
    pattern: /^Constant "(.+)" not found\.?$/i,
    translate: match => `Constante "${match[1]}" não encontrada.`,
  },
  {
    pattern: /^Item "(.+)" not found\.?$/i,
    translate: match => `Item "${match[1]}" não encontrado.`,
  },
  {
    pattern: /^No route for (.+)\.?$/i,
    translate: match => `Rota não encontrada para ${match[1]}.`,
  },
  {
    pattern: /^This license already uses (.+) of (.+) device\(s\)\.?$/i,
    translate: match => `Esta licença já utiliza ${match[1]} de ${match[2]} dispositivo(s).`,
  },
  {
    pattern: /^maxDevices cannot be lower than the (.+) active device\(s\) on this license\.?$/i,
    translate: match =>
      `O limite de dispositivos não pode ser menor que os ${match[1]} dispositivos ativos desta licença.`,
  },
  {
    pattern: /^Bundle version (.+) already exists(?: for this channel)?\.?$/i,
    translate: match => `A versão ${match[1]} do bundle já existe para este canal.`,
  },
  {
    pattern: /^(.+) is required\.?$/i,
    translate: match => `O campo "${match[1]}" é obrigatório.`,
  },
  {
    pattern: /^(.+) must be between (.+)\.?$/i,
    translate: match => `O campo "${match[1]}" deve estar entre ${match[2]}.`,
  },
  {
    pattern: /^(.+) must be at most (.+)\.?$/i,
    translate: match => `O campo "${match[1]}" deve ter no máximo ${match[2]}.`,
  },
  {
    pattern: /^(.+) cannot be lower than (.+)\.?$/i,
    translate: match => `O campo "${match[1]}" não pode ser menor que ${match[2]}.`,
  },
  {
    pattern: /^(.+) already exists(.*)\.?$/i,
    translate: match => `O campo "${match[1]}" já existe${match[2]}.`,
  },
  {
    pattern: /^Unsupported (.+)\.?$/i,
    translate: match => `Não suportado: ${match[1]}.`,
  },
  {
    pattern: /^(.+) must be (?!between |at most |lower than |before )(.+)\.?$/i,
    translate: match => `O campo "${match[1]}" deve ser ${localizeValue(match[2])}.`,
  },
  {
    pattern: /^(.+) cannot be greater than (.+)\.?$/i,
    translate: match => `O campo "${match[1]}" não pode ser maior que ${match[2]}.`,
  },
  {
    pattern: /^(.+) must be lower than (.+)\.?$/i,
    translate: match => `O campo "${match[1]}" deve ser menor que ${match[2]}.`,
  },
  {
    pattern: /^(.+) must be before (.+)\.?$/i,
    translate: match => `O campo "${match[1]}" deve ser anterior a ${match[2]}.`,
  },
  {
    pattern: /^(.+) must differ\.?$/i,
    translate: match => `Os campos "${match[1]}" devem ser diferentes.`,
  },
  {
    pattern: /^(.+) cannot be (.+)\.?$/i,
    translate: match => `O campo "${match[1]}" não pode ser ${localizeValue(match[2])}.`,
  },
  {
    pattern: /^(.+) is required for (.+)\.?$/i,
    translate: match => `O campo "${match[1]}" é obrigatório para ${match[2]}.`,
  },
  {
    pattern: /^(.+) is required(.*)\.?$/i,
    translate: match => `O campo "${match[1]}" é obrigatório${match[2]}.`,
  },
  {
    pattern: /^(.+) is invalid\.?$/i,
    translate: match => `O campo "${match[1]}" é inválido.`,
  },
  {
    pattern: /^Invalid ([A-Za-z0-9_.]+)\.?$/i,
    translate: match => `O campo "${match[1]}" é inválido.`,
  },
  {
    pattern: /^(.+) is too large\.?$/i,
    translate: match => `${match[1]} é muito grande.`,
  },
  {
    pattern: /^(.+) exceeds (.+)\.?$/i,
    translate: match => `${match[1]} excede ${match[2]}.`,
  },
  {
    pattern: /^(.+) is not configured(.*)\.?$/i,
    translate: match => `${match[1]} não está configurado${match[2]}.`,
  },
  {
    pattern: /^(.+) is unavailable\.?$/i,
    translate: match => `${match[1]} não está disponível.`,
  },
  {
    pattern: /^(.+) is disabled\.?$/i,
    translate: match => `${match[1]} está desativado.`,
  },
  {
    pattern: /^(.+) was already used\.?$/i,
    translate: match => `${match[1]} já foi utilizado.`,
  },
  {
    pattern: /^(.+) belongs to (.+)\.?$/i,
    translate: match => `${match[1]} pertence a ${match[2]}.`,
  },
  {
    pattern: /^(.+) does not match (.+)\.?$/i,
    translate: match => `${match[1]} não corresponde a ${match[2]}.`,
  },
  {
    pattern: /^(.+) is outside (.+)\.?$/i,
    translate: match => `${match[1]} está fora de ${match[2]}.`,
  },
  {
    pattern: /^(.+) is limited to (.+)\.?$/i,
    translate: match => `${match[1]} é limitado a ${match[2]}.`,
  },
  {
    pattern: /^(.+) not found\.?$/i,
    translate: match => `Não encontrado: ${match[1]}.`,
  },
];

/**
 * Retorna uma mensagem legível em PT-BR. Mensagens já traduzidas ou
 * personalizadas pelo operador passam intactas.
 */
export function localizeApiMessage(message: unknown): string {
  const text = String(message ?? "").trim();
  if (!text) return "Não foi possível concluir a operação.";
  if (EXACT_MESSAGES[text]) return EXACT_MESSAGES[text];
  for (const rule of RULES) {
    const match = rule.pattern.exec(text);
    if (match) return rule.translate(match);
  }
  return text;
}
