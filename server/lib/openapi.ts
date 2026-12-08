export function buildOpenApiDocument(baseUrl: string) {
  const errorSchema = {
    type: "object",
    properties: {
      error: {
        type: "object",
        properties: {
          code: { type: "string" },
          message: { type: "string" },
          details: {},
        },
      },
    },
  };

  const itemSchema = {
    type: "object",
    additionalProperties: true,
    required: ["_key"],
    properties: { _key: { type: "string" } },
  };

  const assetSchema = {
    type: "object",
    properties: {
      key: { type: "string" },
      url: { type: "string" },
      mime: { type: "string" },
      size: { type: "integer" },
      kind: { type: "string" },
      version: { type: "integer" },
      folder: { type: "string" },
      filename: { type: "string" },
      path: { type: "string", description: "Relative path the client should use when saving locally" },
      metadata: { type: "object", nullable: true },
      tags: { type: "array", items: { type: "string" } },
      requiredTags: { type: "array", items: { type: "string" } },
      protected: { type: "boolean" },
      sha256: { type: "string", nullable: true },
    },
  };
  const securitySchema = {
    type: "object",
    properties: {
      heartbeatEnabled: { type: "boolean" },
      heartbeatIntervalSec: { type: "integer" },
      heartbeatGraceSec: { type: "integer" },
      payloadProtection: { type: "boolean" },
      forceUpdate: { type: "boolean" },
      minAppVersion: { type: "string", nullable: true },
      forceUpdateMessage: { type: "string", nullable: true },
      latestAppVersion: { type: "string", nullable: true },
      updateUrl: { type: "string", nullable: true },
      updateTitle: { type: "string" },
      updateMessage: { type: "string" },
      updateButtonLabel: { type: "string" },
      updateSplashImageUrl: { type: "string", nullable: true },
      updatePublishedAt: { type: "string", format: "date-time", nullable: true },
      licenseRequired: { type: "boolean" },
      hwidEnforcement: { type: "boolean" },
    },
  };
  const announcementSchema = {
    type: "object",
    properties: {
      id: { type: "integer" },
      title: { type: "string" },
      body: { type: "string" },
      severity: { type: "string", enum: ["info", "warning", "critical"] },
      audienceTags: { type: "array", items: { type: "string" } },
      startsAt: { type: "string", format: "date-time", nullable: true },
      endsAt: { type: "string", format: "date-time", nullable: true },
      active: { type: "boolean" },
      dismissible: { type: "boolean" },
    },
  };
  const communityMessageSchema = {
    type: "object",
    properties: {
      id: { type: "string", example: "msg_0123456789abcdef01234567" },
      body: { type: "string" },
      author: {
        type: "object",
        properties: {
          id: { type: "string", description: "Pseudônimo derivado do HWID; nunca o HWID bruto." },
          name: { type: "string" },
        },
      },
      createdAt: { type: "string", format: "date-time" },
      audio: {
        type: "object",
        nullable: true,
        properties: {
          id: { type: "string", example: "aud_0123456789abcdef01234567" },
          mime: { type: "string", example: "audio/webm" },
          durationMs: { type: "integer", minimum: 500, maximum: 60000 },
          size: { type: "integer" },
        },
      },
      reportCount: { type: "integer" },
    },
  };
  const variantSchema = {
    type: "object",
    properties: {
      id: { type: "integer" },
      name: { type: "string" },
      group: { type: "string", nullable: true },
      devicePattern: { type: "string", nullable: true },
      priority: { type: "integer" },
      enabled: { type: "boolean" },
      payload: { type: "object", additionalProperties: true },
    },
  };
  const scheduleSchema = {
    type: "object",
    properties: {
      id: { type: "integer" },
      name: { type: "string" },
      action: {
        type: "string",
        enum: ["config.set", "flag.set", "status.set", "announcement.create"],
      },
      payload: { type: "object", additionalProperties: true },
      runAt: { type: "string", format: "date-time" },
      status: { type: "string", enum: ["pending", "running", "applied", "failed", "canceled"] },
      lastError: { type: "string", nullable: true },
      appliedAt: { type: "string", format: "date-time", nullable: true },
    },
  };
  const constantSchema = {
    type: "object",
    properties: {
      key: { type: "string" },
      value: {},
      type: { type: "string", enum: ["string", "number", "boolean", "json"] },
      description: { type: "string", nullable: true },
      version: { type: "integer" },
      enabled: { type: "boolean" },
      updatedAt: { type: "string", format: "date-time" },
    },
  };
  const secretSchema = {
    type: "object",
    properties: {
      key: { type: "string" },
      name: { type: "string" },
      description: { type: "string", nullable: true },
      version: { type: "integer" },
      enabled: { type: "boolean" },
      updatedAt: { type: "string", format: "date-time" },
    },
  };
  const organicSchema = {
    type: "object",
    properties: {
      key: { type: "string" },
      name: { type: "string" },
      baseValue: { type: "number" },
      minValue: { type: "number" },
      maxValue: { type: "number" },
      intensity: { type: "integer", minimum: 0, maximum: 100 },
      distribution: { type: "string", enum: ["uniform", "normal"] },
      smoothing: { type: "integer", minimum: 0, maximum: 100 },
      precision: { type: "integer", minimum: 0, maximum: 4 },
      refreshSec: { type: "integer", minimum: 30, maximum: 86400 },
      version: { type: "integer" },
      enabled: { type: "boolean" },
    },
  };
  const shadowRegionSchema = {
    type: "object",
    required: ["name", "size", "sha256"],
    properties: {
      name: { type: "string" },
      size: { type: "integer", minimum: 1, maximum: 8388608 },
      sha256: { type: "string", pattern: "^[a-fA-F0-9]{64}$" },
      dataBase64: { type: "string", description: "Required only when creating a snapshot" },
    },
  };
  const shadowConfigSchema = {
    type: "object",
    properties: {
      enabled: { type: "boolean" },
      autoSnapshot: { type: "boolean" },
      captureOnOpen: { type: "boolean" },
      intervalSec: { type: "integer", minimum: 60, maximum: 86400 },
      maxRegions: { type: "integer", minimum: 1, maximum: 64 },
      maxBytes: { type: "integer", minimum: 1024, maximum: 8388608 },
      restoreMode: { type: "string", enum: ["manual", "auto", "safe"] },
      conflictPolicy: {
        type: "string",
        enum: ["prefer_baseline", "prefer_current", "manual"],
      },
    },
  };
  const shadowSnapshotSchema = {
    type: "object",
    properties: {
      id: { type: "integer" },
      subject: { type: "string", description: "SHA-256 of app + HWID/member; raw identity is not stored" },
      label: { type: "string" },
      revision: { type: "string" },
      status: { type: "string", enum: ["baseline", "candidate", "archived"] },
      manifest: { type: "array", items: shadowRegionSchema },
      totalBytes: { type: "integer" },
      regionCount: { type: "integer" },
      checksum: { type: "string" },
      createdAt: { type: "string", format: "date-time" },
    },
  };
  const polymorphicModuleSchema = {
    type: "object",
    properties: {
      key: { type: "string" },
      name: { type: "string" },
      description: { type: "string", nullable: true },
      version: { type: "integer" },
      enabled: { type: "boolean" },
      loader: { type: "string", enum: ["js", "wasm", "native", "data"] },
      mime: { type: "string" },
      size: { type: "integer" },
      sha256: { type: "string" },
      obfuscation: { type: "string", enum: ["standard", "aggressive"] },
    },
  };
  const identitySchema = {
    type: "object",
    required: ["schema", "algorithm", "keyId", "signedAt", "version", "identity", "signature"],
    properties: {
      schema: { type: "string", const: "cyberplague.identity.v1" },
      algorithm: { type: "string", const: "Ed25519" },
      keyId: { type: "string" },
      signedAt: { type: "string", format: "date-time" },
      version: { type: "integer" },
      app: {
        type: "object",
        properties: { slug: { type: "string" }, name: { type: "string" } },
      },
      identity: {
        type: "object",
        properties: {
          displayName: { type: "string" },
          tagline: { type: "string", nullable: true },
          description: { type: "string", nullable: true },
          logoUrl: { type: "string", nullable: true },
          splashImageUrl: { type: "string", nullable: true },
          splashBackgroundColor: { type: "string" },
          splashTitle: { type: "string", nullable: true },
          splashSubtitle: { type: "string", nullable: true },
          supportUrl: { type: "string", nullable: true },
          websiteUrl: { type: "string", nullable: true },
          termsUrl: { type: "string", nullable: true },
          privacyUrl: { type: "string", nullable: true },
        },
      },
      update: {
        type: "object",
        nullable: true,
        description: "Update policy covered by the same Ed25519 signature",
        properties: {
          latestVersion: { type: "string", nullable: true },
          minVersion: { type: "string", nullable: true },
          forceUpdate: { type: "boolean" },
          url: { type: "string", nullable: true },
          title: { type: "string" },
          message: { type: "string" },
          forceMessage: { type: "string" },
          buttonLabel: { type: "string" },
          splashImageUrl: { type: "string", nullable: true },
          publishedAt: { type: "string", format: "date-time", nullable: true },
        },
      },
      signature: { type: "string", description: "Base64url Ed25519 signature of the canonical payload" },
      publicKeyUrl: { type: "string" },
      etag: { type: "string" },
    },
  };
  const updateSchema = {
    type: "object",
    properties: {
      available: { type: "boolean" },
      required: { type: "boolean" },
      mandatory: { type: "boolean" },
      latestVersion: { type: "string", nullable: true },
      minVersion: { type: "string", nullable: true },
      currentVersion: { type: "string", nullable: true },
      url: { type: "string", nullable: true },
      title: { type: "string" },
      message: { type: "string" },
      forceMessage: { type: "string" },
      buttonLabel: { type: "string" },
      splashImageUrl: { type: "string", nullable: true },
      publishedAt: { type: "string", format: "date-time", nullable: true },
    },
  };
  const licenseSchema = {
    type: "object",
    properties: {
      id: { type: "integer" },
      label: { type: "string" },
      plan: { type: "string" },
      status: { type: "string", enum: ["active", "blocked", "revoked", "expired"] },
      startsAt: { type: "string", format: "date-time" },
      expiresAt: { type: "string", format: "date-time", nullable: true },
      maxDevices: { type: "integer" },
      devicesUsed: { type: "integer" },
      remainingDevices: { type: "integer" },
    },
  };
  const licenseDeviceSchema = {
    type: "object",
    properties: {
      id: { type: "integer" },
      label: { type: "string", nullable: true },
      model: { type: "string", nullable: true },
      manufacturer: { type: "string", nullable: true },
      osVersion: { type: "string", nullable: true },
      appVersion: { type: "string", nullable: true },
      status: { type: "string", enum: ["active", "blocked", "revoked"] },
      firstSeenAt: { type: "string", format: "date-time" },
      lastSeenAt: { type: "string", format: "date-time" },
    },
  };

  const appParam = {
    name: "app",
    in: "path",
    required: true,
    schema: { type: "string" },
    description: "App slug",
  };
  const envParam = {
    name: "environment",
    in: "query",
    required: false,
    schema: { type: "string", enum: ["development", "staging", "production"], default: "production" },
  };
  const keyParam = {
    name: "key",
    in: "path",
    required: true,
    schema: { type: "string" },
    description: "Asset, constant, secret or organic-variable key",
  };
  const idParam = {
    name: "id",
    in: "path",
    required: true,
    schema: { type: "integer" },
  };
  const sessionHeader = {
    name: "x-cyber-plague-session",
    in: "header",
    required: true,
    schema: { type: "string" },
    description: "Shield session token returned by POST /shield/session.",
  };
  const shieldConfigSchema = {
    type: "object",
    properties: {
      enabled: { type: "boolean" },
      sessionTtlSec: { type: "integer" },
      challengeEnabled: { type: "boolean" },
      challengeIntervalSec: { type: "integer" },
      challengeTtlSec: { type: "integer" },
      maxChallengeFailures: { type: "integer" },
      blockOnDebugger: { type: "boolean" },
      blockOnHook: { type: "boolean" },
      blockOnEmulator: { type: "boolean" },
      riskThreshold: { type: "integer" },
      responseEncryption: { type: "boolean" },
      keepaliveSec: { type: "integer" },
      assetGrantRequired: { type: "boolean" },
      grantTtlSec: { type: "integer" },
      vmEnabled: { type: "boolean" },
      halEnabled: { type: "boolean" },
      behaviorSync: { type: "boolean" },
      offProcessEnabled: { type: "boolean" },
    },
  };
  const shieldSessionSchema = {
    type: "object",
    properties: {
      token: { type: "string" },
      expiresAt: { type: "string", format: "date-time" },
      sessionId: { type: "string" },
      subject: { type: "string" },
      keyEpoch: { type: "integer" },
      risk: { type: "integer" },
      reasons: { type: "array", items: { type: "string" } },
      config: { $ref: "#/components/schemas/ShieldConfig" },
      keepaliveSec: { type: "integer" },
      encryption: { type: "string", enum: ["NXRES1", "none"] },
      hal: { type: "object", additionalProperties: true },
    },
  };
  const hotfixBundleSchema = {
    type: "object",
    properties: {
      id: { type: "integer" },
      version: { type: "integer" },
      channel: { type: "string" },
      platform: { type: "string" },
      sha256: { type: "string" },
      minAppVersion: { type: "string", nullable: true },
      maxAppVersion: { type: "string", nullable: true },
      notes: { type: "string", nullable: true },
      publishedAt: { type: "string", format: "date-time", nullable: true },
    },
  };
  const hotfixResponseSchema = {
    type: "object",
    properties: {
      app: {
        type: "object",
        properties: { slug: { type: "string" }, name: { type: "string" } },
      },
      bundle: { $ref: "#/components/schemas/HotfixBundle" },
      envelope: {
        type: "string",
        description:
          "Base64 of NXHOT1 | version | flags | headerLen | header | IV | tag | ciphertext",
      },
      encoding: { type: "string", enum: ["base64"] },
      keyMode: { type: "string", enum: ["session", "api", "response"] },
      key: {
        type: "string",
        nullable: true,
        description: "Present only for keyMode=response; 32 random bytes in base64.",
      },
      expiresAt: { type: "string", format: "date-time" },
      ciphertextSha256: { type: "string" },
      etag: { type: "string" },
    },
  };
  const engineHooksResponseSchema = {
    allOf: [
      { $ref: "#/components/schemas/HotfixResponse" },
      {
        type: "object",
        properties: {
          engine: {
            type: "object",
            properties: {
              tier: { type: "string", enum: ["low", "mid", "high"] },
              channel: { type: "string" },
              version: { type: "integer" },
              hooks: {
                type: "object",
                additionalProperties: { type: "string" },
              },
            },
          },
          manifest: { type: "object", additionalProperties: true },
          signature: {
            type: "object",
            nullable: true,
            properties: {
              payload: { type: "string" },
              signature: { type: "string" },
              keyId: { type: "string" },
            },
          },
        },
      },
    ],
  };
  const contractPatchOperationSchema = {
    type: "object",
    required: ["op"],
    properties: {
      op: {
        type: "string",
        enum: [
          "set_contract",
          "alias_path",
          "map_field",
          "set_header",
          "enable_feature",
          "disable_feature",
          "shim",
        ],
      },
      version: { type: "integer", minimum: 1, maximum: 100 },
      from: { type: "string", description: "Absolute safe path, optionally ending in /*" },
      to: { type: "string" },
      legacy: { type: "string" },
      current: { type: "string" },
      direction: { type: "string", enum: ["request", "response", "both"] },
      name: { type: "string" },
      value: { type: "string" },
      key: { type: "string" },
      config: {
        type: "object",
        additionalProperties: true,
        description: "Small declarative JSON config for an allowlisted shim; never code.",
      },
    },
    additionalProperties: false,
    description:
      "Declarative operation. Unknown operations and unknown fields are rejected by the server and by the SDK.",
  };
  const contractPatchSchema = {
    type: "object",
    properties: {
      id: { type: "integer" },
      name: { type: "string" },
      version: { type: "integer" },
      sourceContract: { type: "integer" },
      targetContract: { type: "integer" },
      platform: { type: "string" },
      channel: { type: "string" },
      minAppVersion: { type: "string", nullable: true },
      maxAppVersion: { type: "string", nullable: true },
      priority: { type: "integer" },
      status: { type: "string", enum: ["draft", "published", "archived"] },
      sha256: { type: "string" },
      notes: { type: "string", nullable: true },
      createdAt: { type: "string", format: "date-time" },
      updatedAt: { type: "string", format: "date-time" },
      publishedAt: { type: "string", format: "date-time", nullable: true },
      operations: { type: "array", items: contractPatchOperationSchema },
    },
  };
  const contractPatchDeliverySchema = {
    type: "object",
    properties: {
      app: {
        type: "object",
        properties: { slug: { type: "string" }, name: { type: "string" } },
      },
      appVersion: { type: "string", nullable: true },
      contractVersion: { type: "integer", nullable: true },
      targetContract: { type: "integer" },
      platform: { type: "string" },
      channel: { type: "string" },
      patch: { allOf: [contractPatchSchema], nullable: true },
      envelope: {
        type: "object",
        nullable: true,
        properties: {
          payload: { type: "string", description: "Base64url canonical payload" },
          signature: { type: "string", description: "Base64url Ed25519 signature" },
          keyId: { type: "string" },
        },
      },
      expiresAt: { type: "string", format: "date-time" },
      upToDate: { type: "boolean" },
      reason: { type: "string" },
      signingConfigured: { type: "boolean" },
    },
  };
  const runtimeMapSchema = {
    type: "object",
    properties: {
      version: { type: "integer" },
      key: { type: "string" },
      platform: { type: "string" },
      appVersion: { type: "string" },
      totalSize: { type: "integer" },
      fields: {
        type: "array",
        items: {
          type: "object",
          required: ["name", "type", "offset"],
          properties: {
            name: { type: "string" },
            type: {
              type: "string",
              enum: [
                "f32",
                "f64",
                "i32",
                "u32",
                "i64",
                "u64",
                "bool",
                "vec2",
                "vec3",
                "vec4",
                "bytes",
              ],
            },
            offset: {
              type: "integer",
              description: "Offset relative to the app's own ParameterStore buffer.",
            },
            size: { type: "integer" },
            align: { type: "integer" },
            min: { type: "number" },
            max: { type: "number" },
            default: {},
            note: { type: "string" },
          },
        },
      },
    },
  };
  const capabilitySchema = {
    type: "object",
    required: ["id", "name", "abiVersion", "status", "available", "reason"],
    properties: {
      id: { type: "string", description: "Stable capability ID resolved by the engine itself" },
      name: { type: "string" },
      description: { type: "string", nullable: true },
      category: { type: "string" },
      abiVersion: { type: "string" },
      status: { type: "string", enum: ["active", "deprecated", "disabled"] },
      available: { type: "boolean" },
      reason: {
        type: "string",
        enum: [
          "ok",
          "disabled",
          "platform_mismatch",
          "version_mismatch",
          "abi_mismatch",
        ],
      },
      deprecated: { type: "boolean" },
      platforms: { type: "array", items: { type: "string" } },
      minAppVersion: { type: "string", nullable: true },
      maxAppVersion: { type: "string", nullable: true },
      paramsSchema: { type: "object", additionalProperties: true, nullable: true },
      fallback: {},
      metadata: { type: "object", additionalProperties: true, nullable: true },
      version: { type: "integer" },
    },
  };
  const capabilityManifestSchema = {
    type: "object",
    required: ["schema", "app", "manifest", "client", "compatibility", "capabilities"],
    properties: {
      schema: { type: "string", const: "cyberplague.runtime.manifest.v1" },
      app: {
        type: "object",
        properties: { slug: { type: "string" }, name: { type: "string" } },
      },
      manifest: {
        type: "object",
        properties: {
          version: { type: "string" },
          etag: { type: "string" },
          generatedAt: { type: "string", format: "date-time" },
        },
      },
      client: {
        type: "object",
        properties: {
          platform: { type: "string" },
          appVersion: { type: "string", nullable: true },
          buildId: { type: "string", nullable: true },
          abiVersion: { type: "string", nullable: true },
        },
      },
      compatibility: {
        type: "object",
        properties: {
          checked: { type: "boolean" },
          compatible: { type: "boolean" },
          available: { type: "integer" },
          unavailable: { type: "integer" },
          issues: {
            type: "array",
            items: {
              type: "object",
              properties: {
                id: { type: "string" },
                reason: { type: "string" },
                status: { type: "string" },
              },
            },
          },
        },
      },
      capabilities: { type: "array", items: capabilitySchema },
      fallback: {
        type: "object",
        properties: {
          mode: { type: "string", const: "safe" },
          message: { type: "string" },
        },
      },
    },
  };
  const capabilityEventSchema = {
    type: "object",
    required: ["capability", "status"],
    properties: {
      capability: { type: "string" },
      status: {
        type: "string",
        enum: [
          "resolved",
          "fallback",
          "missing",
          "abi_mismatch",
          "platform_mismatch",
          "version_mismatch",
          "disabled",
          "manifest_error",
        ],
      },
      buildId: { type: "string", nullable: true },
      abiVersion: { type: "string", nullable: true },
      appVersion: { type: "string", nullable: true },
      platform: { type: "string", nullable: true },
      detail: { type: "string", nullable: true },
    },
  };
  const shellEnvelopeSchema = {
    type: "object",
    required: ["shell", "signature", "etag", "version", "source"],
    properties: {
      shell: {
        type: "object",
        additionalProperties: true,
        required: ["schema", "app", "revision", "navigation", "screens", "actions"],
        properties: {
          schema: { type: "string", const: "cyberplague.app.shell.v1" },
          app: { type: "string" },
          revision: { type: "integer" },
          title: { type: "string" },
          navigation: { type: "array", items: { type: "object", additionalProperties: true } },
          screens: { type: "array", items: { type: "object", additionalProperties: true } },
          modules: { type: "array", items: { type: "object", additionalProperties: true } },
          flags: { type: "object", additionalProperties: true },
          actions: { type: "object", additionalProperties: true },
        },
      },
      signature: {
        type: "object",
        required: ["payload", "signature", "keyId"],
        properties: {
          payload: { type: "string" },
          signature: { type: "string" },
          keyId: { type: "string" },
        },
      },
      etag: { type: "string" },
      version: { type: "integer" },
      source: { type: "string", enum: ["published", "default", "target_miss", "invalid", "expired"] },
      publishedAt: { type: "string", format: "date-time", nullable: true },
    },
  };
  const shellEventSchema = {
    type: "object",
    required: ["eventType"],
    properties: {
      eventType: {
        type: "string",
        enum: ["screen_view", "action", "render_error", "module_state", "fallback", "heartbeat"],
      },
      status: { type: "string", enum: ["ok", "error", "blocked", "fallback"] },
      shellVersion: { type: "integer", minimum: 0 },
      screenId: { type: "string", nullable: true },
      moduleId: { type: "string", nullable: true },
      actionId: { type: "string", nullable: true },
      detail: { type: "string", nullable: true },
      hwid: { type: "string", nullable: true },
    },
  };

  return {
    openapi: "3.1.0",
    info: {
      title: "CyberPlague Runtime API",
      version: "1.14.0",
      description:
        "Generic, JSON-first control plane. Every app exposes one runtime bundle plus typed content, assets and libraries.",
    },
    servers: [{ url: `${baseUrl}/api/v1` }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: "apiKey", in: "header", name: "x-api-key" },
        BearerAuth: { type: "http", scheme: "bearer" },
      },
      schemas: {
        Error: errorSchema,
        Item: itemSchema,
        Asset: assetSchema,
        Security: securitySchema,
        Announcement: announcementSchema,
        CommunityMessage: communityMessageSchema,
        Variant: variantSchema,
        Schedule: scheduleSchema,
        Constant: constantSchema,
        Secret: secretSchema,
        OrganicVariable: organicSchema,
        ShadowConfig: shadowConfigSchema,
        ShadowRegion: shadowRegionSchema,
        ShadowSnapshot: shadowSnapshotSchema,
        PolymorphicModule: polymorphicModuleSchema,
        ShieldConfig: shieldConfigSchema,
        ShieldSession: shieldSessionSchema,
        HotfixBundle: hotfixBundleSchema,
        HotfixResponse: hotfixResponseSchema,
        EngineHooksResponse: engineHooksResponseSchema,
        ContractPatchOperation: contractPatchOperationSchema,
        ContractPatch: contractPatchSchema,
        ContractPatchDelivery: contractPatchDeliverySchema,
        RuntimeMap: runtimeMapSchema,
        Capability: capabilitySchema,
        CapabilityManifest: capabilityManifestSchema,
        CapabilityEvent: capabilityEventSchema,
        ShellEnvelope: shellEnvelopeSchema,
        ShellEvent: shellEventSchema,
        Identity: identitySchema,
        UpdateState: updateSchema,
        License: licenseSchema,
        LicenseDevice: licenseDeviceSchema,
      },
    },
    security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
    paths: {
      "/health": {
        get: {
          summary: "Health check",
          security: [],
          responses: { "200": { description: "Service is up" } },
        },
      },
      "/status": {
        get: {
          summary: "Global platform status",
          security: [],
          responses: { "200": { description: "Maintenance flag and message" } },
        },
      },
      "/jump": {
        get: {
          summary: "Discover the current API base URL",
          description:
            "Public, lightweight boot endpoint. The client calls a fixed jump link and receives the current API host, so a server migration does not require a new app build. Aliases: /api/.well-known/cyberplague.json (works on private sites) and /.well-known/cyberplague.json (requires a public site).",
          security: [],
          responses: {
            "200": {
              description: "Current API base URL and cache TTL",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["url", "apiBase", "version", "ttl", "source"],
                    properties: {
                      url: { type: "string", format: "uri" },
                      apiBase: { type: "string", format: "uri" },
                      mirrors: {
                        type: "array",
                        items: { type: "string", format: "uri" },
                        description:
                          "Optional secondary API bases published from CYBER_PLAGUE_MIRROR_URLS for SDK failover.",
                      },
                      version: { type: "integer" },
                      ttl: { type: "integer" },
                      updatedAt: { type: "string", format: "date-time" },
                      source: { type: "string", enum: ["configured", "request-origin"] },
                    },
                  },
                },
              },
            },
            "304": { description: "Not modified since the supplied ETag" },
          },
        },
      },
      "/status/{app}": {
        get: {
          summary: "Effective app status",
          description: "Combines the global kill switch with the app's own status flag.",
          security: [],
          parameters: [appParam],
          responses: { "200": { description: "Effective status and safeToUse flag" } },
        },
      },
      "/admin/app-config": {
        get: {
          summary: "Read the app button configuration",
          description:
            "Admin-only. The API key is bound to one app and must carry the write scope.",
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
          parameters: [envParam],
          responses: {
            "200": { description: "Current button_text, button_action and version" },
          },
        },
        patch: {
          summary: "Update the app button configuration",
          description:
            "Partial update of button_text and button_action. The APK consumes the public app-config route and refreshes the floating menu without a new build.",
          security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
          parameters: [envParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    button_text: { type: "string", minLength: 1, maxLength: 32 },
                    button_action: {
                      type: "string",
                      enum: ["launch_game", "open_modules", "none"],
                    },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Updated button configuration" },
            "400": { description: "Invalid field or action" },
            "401": { description: "Missing or invalid API key" },
            "403": { description: "Key lacks the write scope" },
          },
        },
      },
      "/apps/{app}/app-config": {
        get: {
          summary: "Public app button configuration",
          description:
            "Read-only configuration consumed by the APK. Available when the app has publicRead enabled.",
          security: [],
          parameters: [appParam, envParam],
          responses: {
            "200": { description: "button_text, button_action, version and updated_at" },
          },
        },
      },
      "/runtime/{app}": {
        get: {
          summary: "Complete runtime bundle for an app",
          description:
            "Returns config, flags, collections, assets and libraries in a single payload. Supports ETag and returns 304 when unchanged.",
          parameters: [
            appParam,
            envParam,
            {
              name: "preview",
              in: "query",
              required: false,
              schema: { type: "boolean", default: false },
              description: "Include drafts. Requires a key with the preview scope.",
            },
            {
              name: "group",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Audience group slug. Resolves the group's release channel.",
            },
            {
              name: "member",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "External member key. Resolves the highest-priority group containing it.",
            },
            {
              name: "deviceModel",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Device model used to match config variants.",
            },
            {
              name: "appVersion",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Client version used for force-update checks and variant metadata.",
            },
          ],
          responses: {
            "200": { description: "Runtime bundle" },
            "304": { description: "Not modified" },
            "401": { description: "Missing or invalid key" },
          },
        },
      },
      "/apps/{app}/runtime/manifest": {
        get: {
          summary: "Runtime capability manifest",
          description:
            "Returns the stable capability IDs declared for this app and the compatibility result for the requesting build. The engine resolves each ID internally; the API never returns addresses, offsets or executable code.",
          parameters: [
            appParam,
            {
              name: "platform",
              in: "query",
              required: false,
              schema: { type: "string", default: "android" },
            },
            {
              name: "appVersion",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            {
              name: "abi",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "ABI version implemented by the installed engine.",
            },
            {
              name: "buildId",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Capability manifest",
              content: {
                "application/json": { schema: capabilityManifestSchema },
              },
            },
            "304": { description: "Not modified since the supplied ETag" },
            "401": { description: "Private app without an API key or runtime session" },
          },
        },
      },
      "/apps/{app}/runtime/capabilities/events": {
        post: {
          summary: "Report a capability compatibility event",
          description:
            "Accepts a runtime session or a write API key. The SDK deduplicates events and never blocks app startup on telemetry.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": { schema: capabilityEventSchema },
            },
          },
          responses: {
            "202": { description: "Event accepted" },
            "400": { description: "Invalid capability event" },
            "401": { description: "Missing or invalid runtime session" },
          },
        },
      },
      "/apps/{app}/shell": {
        get: {
          summary: "Signed declarative app shell",
          description:
            "Returns the published cyberplague.app.shell.v1 document with an Ed25519 signature and ETag. The app renders only allowlisted components/actions and falls back to a signed default shell when no revision matches the client targeting.",
          parameters: [
            appParam,
            {
              name: "platform",
              in: "query",
              required: false,
              schema: { type: "string", default: "android" },
            },
            {
              name: "appVersion",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            {
              name: "channel",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Signed shell envelope",
              content: { "application/json": { schema: shellEnvelopeSchema } },
            },
            "304": { description: "Not modified since the supplied ETag" },
            "401": { description: "Private app without an API key or runtime session" },
          },
        },
      },
      "/apps/{app}/shell/key": {
        get: {
          summary: "Public Ed25519 key for shell verification",
          description:
            "Returns the public key and keyId used to sign shell envelopes. Pin this key in the installed app to prevent a MITM key swap.",
          parameters: [appParam],
          responses: {
            "200": { description: "Public key metadata" },
            "404": { description: "App not found" },
            "503": { description: "Endpoint signing key is not configured" },
          },
        },
      },
      "/apps/{app}/shell/events": {
        post: {
          summary: "Report shell renderer telemetry",
          description:
            "Accepts screen views, actions, render errors, module state and fallback events. Requires a runtime session or write API key; the raw HWID is hashed before storage.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: { "application/json": { schema: shellEventSchema } },
          },
          responses: {
            "202": { description: "Event accepted" },
            "400": { description: "Invalid shell event" },
            "401": { description: "Missing or invalid runtime session" },
          },
        },
      },
      "/apps/{app}": {
        get: {
          summary: "Public app metadata",
          parameters: [appParam],
          responses: { "200": { description: "App" }, "404": { description: "Not found" } },
        },
      },
      "/apps/{app}/resilience": {
        get: {
          summary: "Resilience profile for a device",
          description:
            "Normalizes hardware into an opaque profile, returns input interpolation parameters and a native memory-shifting plan, and publishes the mutable delivery policy. The API does not read process memory or inject input.",
          parameters: [
            appParam,
            {
              name: "model",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Device model. The alias deviceModel is also accepted.",
            },
            {
              name: "manufacturer",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            {
              name: "osVersion",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            {
              name: "hwid",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Raw HWID. It is hashed with HMAC and never returned.",
            },
            {
              name: "ramMb",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 128, maximum: 65536 },
            },
            {
              name: "cpuCores",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 32 },
            },
            {
              name: "refreshRate",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 30, maximum: 240 },
            },
            {
              name: "jitterMs",
              in: "query",
              required: false,
              schema: { type: "number", minimum: 0, maximum: 1000 },
            },
            {
              name: "frameTimeMs",
              in: "query",
              required: false,
              schema: { type: "number", minimum: 0, maximum: 1000 },
            },
          ],
          responses: {
            "200": {
              description: "Hardware profile, input policy, memory plan and delivery policy",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["hardware", "input", "memory", "delivery"],
                    properties: {
                      hardware: {
                        type: "object",
                        properties: {
                          hardwareId: { type: "string", nullable: true },
                          deviceProfileId: { type: "string" },
                          class: { type: "string", enum: ["low", "mid", "high"] },
                          tier: { type: "integer", enum: [1, 2, 3] },
                          source: { type: "string", enum: ["declared", "default"] },
                        },
                      },
                      input: {
                        type: "object",
                        properties: {
                          algorithm: { type: "string" },
                          contract: { type: "string" },
                          smoothing: { type: "number" },
                          inputSmoothing: { type: "number" },
                          pollingMs: { type: "integer" },
                          burstLimit: { type: "integer" },
                          deadzonePx: { type: "number" },
                          maxDeltaPx: { type: "number" },
                        },
                      },
                      memory: {
                        type: "object",
                        properties: {
                          strategy: { type: "string" },
                          contract: { type: "string" },
                          executor: { type: "string" },
                          intervalSec: { type: "integer" },
                          maxBlockBytes: { type: "integer" },
                          maxPauseMs: { type: "integer" },
                          generation: { type: "string" },
                          expiresAt: { type: "string", format: "date-time" },
                        },
                      },
                      delivery: {
                        type: "object",
                        properties: {
                          strategy: { type: "string" },
                          header: { type: "string" },
                          cacheControl: { type: "string" },
                        },
                      },
                    },
                  },
                },
              },
            },
            "401": { description: "Missing or invalid key" },
          },
        },
      },
      "/apps/{app}/status": {
        patch: {
          summary: "Update the app system status",
          description: "Requires the write scope. Values: operational, degraded, maintenance.",
          parameters: [appParam],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["state"],
                  properties: {
                    state: { type: "string", enum: ["operational", "degraded", "maintenance"] },
                    message: { type: "string", maxLength: 255 },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Status updated" } },
        },
      },
      "/apps/{app}/groups": {
        get: {
          summary: "List audience groups",
          parameters: [appParam],
          responses: { "200": { description: "Groups and their release channels" } },
        },
      },
      "/apps/{app}/groups/{group}/members": {
        post: {
          summary: "Assign a member to a group",
          description: "Requires the write scope.",
          parameters: [
            appParam,
            { name: "group", in: "path", required: true, schema: { type: "string" } },
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["memberKey"],
                  properties: { memberKey: { type: "string" }, label: { type: "string" } },
                },
              },
            },
          },
          responses: { "201": { description: "Member assigned" } },
        },
      },
      "/apps/{app}/groups/{group}/members/{member}": {
        delete: {
          summary: "Remove a member from a group",
          description: "Requires the write scope.",
          parameters: [
            appParam,
            { name: "group", in: "path", required: true, schema: { type: "string" } },
            { name: "member", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: { "204": { description: "Member removed" } },
        },
      },
      "/apps/{app}/asset-endpoints": {
        get: {
          summary: "List asset origins for failover",
          parameters: [appParam],
          responses: { "200": { description: "Ordered endpoints" } },
        },
      },
      "/apps/{app}/telemetry/device": {
        post: {
          summary: "Record a hardware login event",
          description: "Public and rate-limited. Sends model, manufacturer and OS version; no device IDs.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["deviceModel", "osVersion"],
                  properties: {
                    memberKey: { type: "string" },
                    deviceModel: { type: "string" },
                    manufacturer: { type: "string" },
                    osName: { type: "string", default: "Android" },
                    osVersion: { type: "string" },
                    appVersion: { type: "string" },
                    platform: { type: "string" },
                  },
                },
              },
            },
          },
          responses: { "202": { description: "Accepted" } },
        },
      },
      "/apps/{app}/config/{key}": {
        get: {
          summary: "One published config document",
          parameters: [appParam, envParam, { name: "key", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Config value and version" } },
        },
      },
      "/apps/{app}/collections": {
        get: {
          summary: "List collections",
          parameters: [appParam],
          responses: { "200": { description: "Collections with published item counts" } },
        },
      },
      "/apps/{app}/collections/{collection}/items": {
        get: {
          summary: "List published items",
          parameters: [
            appParam,
            { name: "collection", in: "path", required: true, schema: { type: "string" } },
            { name: "limit", in: "query", schema: { type: "integer", default: 50, maximum: 200 } },
            { name: "offset", in: "query", schema: { type: "integer", default: 0 } },
            { name: "sort", in: "query", schema: { type: "string", enum: ["key", "updated"], default: "key" } },
            { name: "order", in: "query", schema: { type: "string", enum: ["asc", "desc"], default: "asc" } },
          ],
          responses: { "200": { description: "Paginated items" } },
        },
        post: {
          summary: "Create or replace an item",
          description: "Requires the write scope. Data is validated against the collection JSON Schema.",
          parameters: [appParam, { name: "collection", in: "path", required: true, schema: { type: "string" } }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["key", "data"],
                  properties: {
                    key: { type: "string" },
                    data: { type: "object" },
                    status: { type: "string", enum: ["draft", "published"], default: "published" },
                  },
                },
              },
            },
          },
          responses: { "201": { description: "Created" }, "200": { description: "Updated" } },
        },
      },
      "/apps/{app}/collections/{collection}/items/{key}": {
        get: {
          summary: "Get one published item",
          parameters: [
            appParam,
            { name: "collection", in: "path", required: true, schema: { type: "string" } },
            { name: "key", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: { "200": { description: "Item" }, "404": { description: "Not found" } },
        },
        patch: {
          summary: "Update an item",
          description: "Requires the write scope.",
          parameters: [
            appParam,
            { name: "collection", in: "path", required: true, schema: { type: "string" } },
            { name: "key", in: "path", required: true, schema: { type: "string" } },
          ],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { data: { type: "object" }, status: { type: "string", enum: ["draft", "published"] } },
                },
              },
            },
          },
          responses: { "200": { description: "Updated" } },
        },
        delete: {
          summary: "Delete an item",
          description: "Requires the write scope.",
          parameters: [
            appParam,
            { name: "collection", in: "path", required: true, schema: { type: "string" } },
            { name: "key", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: { "204": { description: "Deleted" } },
        },
      },
      "/apps/{app}/assets": {
        get: {
          summary: "List assets",
          parameters: [appParam, { name: "kind", in: "query", schema: { type: "string" } }],
          responses: { "200": { description: "Asset list" } },
        },
        post: {
          summary: "Upload an asset",
          description:
            "Requires the write scope. Send base64 bytes up to 25 MB. Reusing an existing key replaces the file and increments its version.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["filename", "base64"],
                  properties: {
                    key: { type: "string" },
                    filename: { type: "string" },
                    mime: { type: "string" },
                    base64: { type: "string" },
                    folder: { type: "string", default: "/" },
                    metadata: { type: "object" },
                    tags: { type: "array", items: { type: "string" } },
                    requiredTags: { type: "array", items: { type: "string" } },
                    protected: { type: "boolean" },
                  },
                },
              },
            },
          },
          responses: { "201": { description: "Created" }, "200": { description: "Replaced" } },
        },
      },
      "/apps/{app}/assets/{key}": {
        get: {
          summary: "Asset metadata",
          parameters: [
            appParam,
            { name: "key", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: { "200": { description: "Asset" } },
        },
        patch: {
          summary: "Update asset metadata and local path",
          description: "Requires the write scope. Sets folder, filename and the path delivered to clients.",
          parameters: [
            appParam,
            { name: "key", in: "path", required: true, schema: { type: "string" } },
          ],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    folder: { type: "string" },
                    filename: { type: "string" },
                    path: { type: "string" },
                    tags: { type: "array", items: { type: "string" } },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Asset updated" } },
        },
      },
      "/apps/{app}/libraries": {
        get: {
          summary: "List global and app libraries",
          parameters: [appParam],
          responses: { "200": { description: "Libraries" } },
        },
      },
      "/apps/{app}/releases": {
        post: {
          summary: "Publish a release",
          description:
            "Requires the write scope. Compiles published configs, items, assets and libraries into an immutable bundle.",
          parameters: [appParam, envParam],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    note: { type: "string" },
                    channel: { type: "string", default: "stable" },
                  },
                },
              },
            },
          },
          responses: { "201": { description: "Release created" } },
        },
      },
      "/apps/{app}/heartbeat": {
        post: {
          summary: "Anti-crack heartbeat",
          description:
            "Validates HWID and app version, returns a short-lived HMAC session token and the current status. Responds 426 when a force update is required and 403 for banned HWIDs.",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    hwid: { type: "string" },
                    appVersion: { type: "string" },
                    member: { type: "string" },
                    deviceModel: { type: "string" },
                    osVersion: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Session token, interval, status and update state" },
            "403": { description: "HWID banned" },
            "426": { description: "Force update required" },
          },
        },
      },
      "/apps/{app}/security": {
        get: {
          summary: "Read security settings",
          parameters: [appParam],
          responses: {
            "200": {
              description: "Security settings",
              content: { "application/json": { schema: { $ref: "#/components/schemas/Security" } } },
            },
          },
        },
        patch: {
          summary: "Update security settings",
          description: "Requires the write scope.",
          parameters: [appParam],
          requestBody: {
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/Security" },
              },
            },
          },
          responses: { "200": { description: "Updated security settings" } },
        },
      },
      "/apps/{app}/hwid-bans": {
        get: {
          summary: "List HWID bans",
          parameters: [appParam],
          responses: { "200": { description: "Bans" } },
        },
        post: {
          summary: "Ban a HWID",
          description: "Requires the write scope.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["hwid"],
                  properties: {
                    hwid: { type: "string" },
                    reason: { type: "string" },
                    expiresAt: { type: "string", format: "date-time", nullable: true },
                  },
                },
              },
            },
          },
          responses: { "201": { description: "Banned" } },
        },
      },
      "/apps/{app}/hwid-bans/{id}": {
        delete: {
          summary: "Remove a HWID ban",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "204": { description: "Removed" } },
        },
      },
      "/apps/{app}/constants": {
        get: {
          summary: "Read live constants",
          description:
            "Returns enabled constants for the environment with an ETag. Constants are resolved live and are not frozen into releases.",
          parameters: [appParam, envParam],
          responses: {
            "200": { description: "Constants map, types, revision and ETag" },
            "304": { description: "Not modified" },
          },
        },
      },
      "/apps/{app}/constants/{key}": {
        get: {
          summary: "Read one constant",
          parameters: [appParam, keyParam, envParam],
          responses: { "200": { description: "Constant value and metadata" } },
        },
        put: {
          summary: "Create or update a constant",
          description: "Requires the write scope. Increments the constant version.",
          parameters: [appParam, keyParam, envParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["value"],
                  properties: {
                    value: {},
                    type: { type: "string", enum: ["string", "number", "boolean", "json"] },
                    description: { type: "string", nullable: true },
                    enabled: { type: "boolean" },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Upserted constant" } },
        },
        delete: {
          summary: "Delete a constant",
          description: "Requires the write scope.",
          parameters: [appParam, keyParam, envParam],
          responses: { "204": { description: "Deleted" } },
        },
      },
      "/apps/{app}/vault/open": {
        post: {
          summary: "Open the runtime vault",
          description:
            "Requires an API key with read scope. Issues a short-lived session and returns each enabled secret as an AES-256-GCM envelope bound to that session, secret key and version.",
          parameters: [appParam],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    hwid: { type: "string" },
                    member: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Session token, expiry, revision and encrypted entries" },
            "403": { description: "Banned HWID" },
          },
        },
      },
      "/apps/{app}/organic": {
        get: {
          summary: "Read organic values for this device",
          description:
            "Returns deterministic values for the HWID/member and current refresh window. ETag changes when the window changes.",
          parameters: [
            appParam,
            envParam,
            { name: "hwid", in: "query", schema: { type: "string" } },
            { name: "member", in: "query", schema: { type: "string" } },
          ],
          responses: { "200": { description: "Values, specs, subject and refreshAt" } },
        },
      },
      "/apps/{app}/organic/variables": {
        get: {
          summary: "List organic variable definitions",
          parameters: [appParam],
          responses: { "200": { description: "Variable definitions" } },
        },
      },
      "/apps/{app}/organic/variables/{key}": {
        put: {
          summary: "Create or update an organic variable",
          description: "Requires the write scope.",
          parameters: [appParam, keyParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["baseValue", "minValue", "maxValue"],
                  properties: {
                    name: { type: "string" },
                    description: { type: "string", nullable: true },
                    baseValue: { type: "number" },
                    minValue: { type: "number" },
                    maxValue: { type: "number" },
                    intensity: { type: "integer", minimum: 0, maximum: 100 },
                    distribution: { type: "string", enum: ["uniform", "normal"] },
                    smoothing: { type: "integer", minimum: 0, maximum: 100 },
                    precision: { type: "integer", minimum: 0, maximum: 4 },
                    refreshSec: { type: "integer", minimum: 30, maximum: 86400 },
                    enabled: { type: "boolean" },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Upserted variable" } },
        },
        delete: {
          summary: "Delete an organic variable",
          description: "Requires the write scope.",
          parameters: [appParam, keyParam],
          responses: { "204": { description: "Deleted" } },
        },
      },
      "/apps/{app}/shadow": {
        get: {
          summary: "Read Shadow State policy and recent snapshots",
          parameters: [appParam],
          responses: { "200": { description: "Config, most recent baseline and snapshots" } },
        },
      },
      "/apps/{app}/shadow/config": {
        put: {
          summary: "Update Shadow State policy",
          description: "Requires the write scope.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": { schema: { $ref: "#/components/schemas/ShadowConfig" } },
            },
          },
          responses: { "200": { description: "Updated config" } },
        },
      },
      "/apps/{app}/shadow/open": {
        post: {
          summary: "Open a Shadow State session",
          description:
            "Returns policy, the baseline for this HWID/member and a short-lived token. Accepts an API key or a heartbeat session.",
          parameters: [appParam],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    hwid: { type: "string" },
                    member: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Config, baseline, capture nonce and session token" },
            "403": { description: "Banned HWID" },
          },
        },
      },
      "/apps/{app}/shadow/snapshot": {
        post: {
          summary: "Upload an encrypted-at-rest shadow snapshot",
          description:
            "Accepts a write API key or a Shadow session. Each region must carry its own SHA-256 and base64 data.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["hwid", "regions"],
                  properties: {
                    hwid: { type: "string" },
                    member: { type: "string" },
                    label: { type: "string" },
                    setBaseline: { type: "boolean" },
                    regions: {
                      type: "array",
                      minItems: 1,
                      maxItems: 64,
                      items: { $ref: "#/components/schemas/ShadowRegion" },
                    },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Snapshot metadata" },
            "400": { description: "Invalid region, hash, size or limit" },
          },
        },
      },
      "/apps/{app}/shadow/validate": {
        post: {
          summary: "Compare current region hashes with the baseline",
          description:
            "Returns changed, missing and extra regions plus a recommendation based on the conflict policy.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["regions"],
                  properties: {
                    hwid: { type: "string" },
                    member: { type: "string" },
                    regions: {
                      type: "array",
                      minItems: 1,
                      items: { $ref: "#/components/schemas/ShadowRegion" },
                    },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Drift report and recommendation" } },
        },
      },
      "/apps/{app}/shadow/restore": {
        post: {
          summary: "Download a signed restore envelope",
          description:
            "Returns a session token and an AES-256-GCM envelope for a snapshot owned by this device. Requires an HWID; the SDK derives the key from the session and snapshot revision.",
          parameters: [appParam],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    hwid: { type: "string" },
                    member: { type: "string" },
                    snapshotId: { type: "integer" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Snapshot metadata, token and encrypted envelope" },
            "404": { description: "No baseline available for this device" },
            "403": { description: "Snapshot belongs to another device" },
          },
        },
      },
      "/apps/{app}/shadow/snapshots": {
        get: {
          summary: "List shadow snapshot metadata",
          parameters: [appParam],
          responses: { "200": { description: "Snapshots without ciphertext" } },
        },
      },
      "/apps/{app}/shadow/snapshots/{id}": {
        delete: {
          summary: "Delete a shadow snapshot",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "204": { description: "Deleted" } },
        },
      },
      "/apps/{app}/modules": {
        get: {
          summary: "List polymorphic modules",
          description: "Returns metadata only; source bytes are never exposed.",
          parameters: [appParam],
          responses: { "200": { description: "Module metadata" } },
        },
      },
      "/apps/{app}/modules/{key}": {
        put: {
          summary: "Publish or replace a module",
          description: "Requires the write scope. Source is base64 and limited to 8 MB.",
          parameters: [appParam, keyParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["sourceBase64"],
                  properties: {
                    name: { type: "string" },
                    description: { type: "string", nullable: true },
                    sourceBase64: { type: "string" },
                    loader: { type: "string", enum: ["js", "wasm", "native", "data"] },
                    mime: { type: "string" },
                    obfuscation: { type: "string", enum: ["standard", "aggressive"] },
                    enabled: { type: "boolean" },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Module metadata" } },
        },
        delete: {
          summary: "Delete a module",
          description: "Requires the write scope.",
          parameters: [appParam, keyParam],
          responses: { "204": { description: "Deleted" } },
        },
      },
      "/apps/{app}/modules/{key}/payload": {
        post: {
          summary: "Deliver a module in a unique polymorphic envelope",
          description:
            "Every call gets a fresh session key, IV, padding and optional block permutation. The response includes moduleManifest and an Ed25519 moduleSignature over the canonical manifest; clients must verify it before consuming the payload. Cache-Control is no-store.",
          parameters: [appParam, keyParam],
          requestBody: {
            content: {
              "application/json": {
                schema: { type: "object", properties: { hwid: { type: "string" } } },
              },
            },
          },
          responses: {
            "200": { description: "Token, module metadata, signed moduleManifest and NXPM1 envelope" },
            "400": { description: "Module disabled or failed integrity check" },
          },
        },
      },
      "/apps/{app}/assets/{key}/payload": {
        get: {
          summary: "Download a protected payload",
          description:
            "Returns the raw asset or an AES-256-GCM envelope (NXPAY1). Protected payloads require a heartbeat session when heartbeat is enabled. The AES key is derived from the session key, asset key and version.",
          parameters: [
            appParam,
            keyParam,
            { name: "hwid", in: "query", schema: { type: "string" } },
            { name: "x-cyber-plague-session", in: "header", schema: { type: "string" } },
          ],
          responses: {
            "200": { description: "Binary asset or NXPAY1 envelope" },
            "403": { description: "Tag restriction or banned HWID" },
            "426": { description: "Force update required" },
          },
        },
      },
      "/apps/{app}/assets/{key}/manifest": {
        get: {
          summary: "Chunked download manifest",
          parameters: [appParam, keyParam],
          responses: {
            "200": {
              description:
                "Size, per-session chunk plan (chunks/offsets/sizes), compression, sha256 and a delivery object. Chunk sizes vary between deliveries; the same delivery id reproduces the same plan.",
            },
          },
        },
      },
      "/apps/{app}/assets/{key}/chunks/{index}": {
        get: {
          summary: "Download one chunk",
          description:
            "Returns one binary chunk. Requires the delivery id from the manifest. The chunk may be gzip/deflate compressed (X-Cyber-Plague-Chunk-Compression) and, when protected, is an AES-256-GCM envelope. X-Cyber-Plague-Chunk-Sha256 is the hash of the plaintext chunk after decompression.",
          parameters: [
            appParam,
            keyParam,
            { name: "index", in: "path", required: true, schema: { type: "integer", minimum: 0 } },
            { name: "x-cyber-plague-session", in: "header", schema: { type: "string" } },
            {
              name: "x-cyber-plague-delivery",
              in: "header",
              schema: { type: "string" },
              description: "Delivery id from the manifest; chunks reuse it in the cache key.",
            },
          ],
          responses: { "200": { description: "Chunk bytes" } },
        },
      },
      "/apps/{app}/assets/{key}/download": {
        get: {
          summary: "Direct asset download",
          parameters: [appParam, keyParam],
          responses: { "200": { description: "Raw asset bytes" } },
        },
      },
      "/apps/{app}/assets/{key}/link": {
        post: {
          summary: "Create a temporary download link",
          description: "Requires the write scope. Returns an absolute URL under /dl/{token}.",
          parameters: [appParam, keyParam],
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    expiresMinutes: { type: "integer", minimum: 1, maximum: 10080, default: 60 },
                    maxDownloads: { type: "integer", minimum: 1, nullable: true },
                  },
                },
              },
            },
          },
          responses: { "201": { description: "Temporary URL, expiry and download limit" } },
        },
      },
      "/dl/{token}": {
        get: {
          summary: "Resolve a temporary download link",
          security: [],
          parameters: [
            { name: "token", in: "path", required: true, schema: { type: "string" } },
          ],
          responses: {
            "200": { description: "Asset bytes" },
            "410": { description: "Link expired or exhausted" },
          },
        },
      },
      "/apps/{app}/tree": {
        get: {
          summary: "Remote file tree",
          description:
            "Builds the expected folder/file tree from asset paths and published configs. Pass hwid to compare the last device report.",
          parameters: [
            appParam,
            { name: "q", in: "query", schema: { type: "string" } },
            { name: "hwid", in: "query", schema: { type: "string" } },
            envParam,
          ],
          responses: { "200": { description: "Tree, optional device report and comparison" } },
        },
      },
      "/apps/{app}/telemetry/error": {
        post: {
          summary: "Report an app error or crash",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["message"],
                  properties: {
                    hwid: { type: "string" },
                    member: { type: "string" },
                    level: { type: "string", enum: ["warn", "error", "fatal"] },
                    message: { type: "string" },
                    stack: { type: "string" },
                    appVersion: { type: "string" },
                    deviceModel: { type: "string" },
                    osVersion: { type: "string" },
                    context: { type: "object", additionalProperties: true },
                  },
                },
              },
            },
          },
          responses: { "202": { description: "Recorded" } },
        },
      },
      "/apps/{app}/telemetry/tamper": {
        post: {
          summary: "Report an E_TAMPER event from the Memory Broker",
          description:
            "Authenticated with a write-scoped API key. Records an auditable broker.tamper activity with reason, region and session; no memory contents are accepted.",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["reason"],
                  properties: {
                    reason: { type: "string" },
                    regionId: { type: "string" },
                    sessionId: { type: "string" },
                    source: { type: "string" },
                    severity: { type: "string", enum: ["high", "critical"] },
                    metadata: { type: "object", additionalProperties: true },
                  },
                },
              },
            },
          },
          responses: {
            "202": { description: "Event accepted with code E_TAMPER" },
            "401": { description: "Missing or invalid write API key" },
          },
        },
      },
      "/apps/{app}/telemetry/files": {
        post: {
          summary: "Report the device file tree",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    hwid: { type: "string" },
                    member: { type: "string" },
                    deviceModel: { type: "string" },
                    osVersion: { type: "string" },
                    appVersion: { type: "string" },
                    rootPath: { type: "string" },
                    files: { type: "array", items: { type: "object", additionalProperties: true } },
                    configs: { type: "object", additionalProperties: true },
                  },
                },
              },
            },
          },
          responses: { "202": { description: "Recorded" } },
        },
      },
      "/apps/{app}/chat/messages": {
        get: {
          summary: "List community chat messages",
          description:
            "Requires a valid runtime session. Messages are moderated server-side and authors are pseudonymous.",
          parameters: [appParam],
          responses: {
            "200": {
              description: "Messages in chronological order",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      messages: {
                        type: "array",
                        items: { $ref: "#/components/schemas/CommunityMessage" },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        post: {
          summary: "Send a community chat message",
          description:
            "Requires a valid runtime session. The server rejects blocked language and rate-limits by pseudonymous author.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    body: { type: "string", maxLength: 2000 },
                    audio: {
                      type: "object",
                      description:
                        "Áudio curto em data URL base64 (máx. 1,5 MB, 0,5–60 s). Obrigatório apenas quando body está vazio.",
                      required: ["dataUrl", "durationMs"],
                      properties: {
                        dataUrl: { type: "string", example: "data:audio/webm;base64,..." },
                        durationMs: { type: "integer", minimum: 500, maximum: 60000 },
                      },
                    },
                  },
                },
              },
            },
          },
          responses: {
            "201": {
              description: "Created",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      ok: { type: "boolean" },
                      message: { $ref: "#/components/schemas/CommunityMessage" },
                    },
                  },
                },
              },
            },
          },
        },
      },
      "/apps/{app}/chat/messages/{messageId}/reports": {
        post: {
          summary: "Report a community message",
          description: "Requires a valid runtime session; duplicate reports by the same author are idempotent.",
          parameters: [
            appParam,
            { name: "messageId", in: "path", required: true, schema: { type: "string" } },
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["reason"],
                  properties: { reason: { type: "string", maxLength: 500 } },
                },
              },
            },
          },
          responses: { "202": { description: "Report accepted" } },
        },
      },
      "/apps/{app}/chat/audio/{audioId}": {
        get: {
          summary: "Play a community chat audio message",
          description:
            "Requires a valid runtime session in the x-cyber-plague-session header or the session query parameter. Returns the original audio bytes.",
          parameters: [
            appParam,
            { name: "audioId", in: "path", required: true, schema: { type: "string" } },
            { name: "session", in: "query", required: false, schema: { type: "string" } },
          ],
          responses: {
            "200": {
              description: "Audio bytes",
              content: { "audio/webm": { schema: { type: "string", format: "binary" } } },
            },
          },
        },
      },
      "/apps/{app}/broadcasts/poll": {
        get: {
          summary: "Poll active broadcasts",
          description:
            "Returns active announcements as banner events. When none are active, returns an all_clear event.",
          parameters: [appParam],
          responses: { "200": { description: "Broadcast events" } },
        },
      },
      "/apps/{app}/community/messages": {
        get: {
          summary: "Moderation: list community messages",
          description: "Requires the write scope. Includes hidden messages and report counts.",
          parameters: [appParam],
          responses: { "200": { description: "Messages" } },
        },
      },
      "/apps/{app}/community/reports": {
        get: {
          summary: "Moderation: list community reports",
          description: "Requires the write scope.",
          parameters: [appParam],
          responses: { "200": { description: "Reported messages" } },
        },
      },
      "/apps/{app}/community/messages/{messageId}": {
        patch: {
          summary: "Moderation: hide or restore a message",
          description: "Requires the write scope.",
          parameters: [
            appParam,
            { name: "messageId", in: "path", required: true, schema: { type: "string" } },
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["status"],
                  properties: { status: { type: "string", enum: ["visible", "hidden"] } },
                },
              },
            },
          },
          responses: { "200": { description: "Updated" } },
        },
      },
      "/apps/{app}/announcements": {
        get: {
          summary: "List announcements",
          description: "Public clients receive only active announcements inside their tag audience.",
          parameters: [appParam],
          responses: {
            "200": {
              description: "Announcements",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      announcements: {
                        type: "array",
                        items: { $ref: "#/components/schemas/Announcement" },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        post: {
          summary: "Create an announcement",
          description: "Requires the write scope.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  allOf: [{ $ref: "#/components/schemas/Announcement" }],
                  required: ["title", "body"],
                },
              },
            },
          },
          responses: { "201": { description: "Created" } },
        },
      },
      "/apps/{app}/announcements/{id}": {
        patch: {
          summary: "Update an announcement",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "200": { description: "Updated" } },
        },
        delete: {
          summary: "Delete an announcement",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "204": { description: "Deleted" } },
        },
      },
      "/apps/{app}/variants": {
        get: {
          summary: "List config variants",
          parameters: [appParam],
          responses: { "200": { description: "Variants" } },
        },
        post: {
          summary: "Create a config variant",
          description: "Requires the write scope. Matches by group and optional device glob.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  allOf: [{ $ref: "#/components/schemas/Variant" }],
                  required: ["name", "payload"],
                },
              },
            },
          },
          responses: { "201": { description: "Created" } },
        },
      },
      "/apps/{app}/variants/{id}": {
        patch: {
          summary: "Update a config variant",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "200": { description: "Updated" } },
        },
        delete: {
          summary: "Delete a config variant",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "204": { description: "Deleted" } },
        },
      },
      "/apps/{app}/schedules": {
        get: {
          summary: "List scheduled changes",
          parameters: [appParam],
          responses: { "200": { description: "Schedules" } },
        },
        post: {
          summary: "Schedule a change",
          description: "Requires the write scope.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  allOf: [{ $ref: "#/components/schemas/Schedule" }],
                  required: ["name", "action", "payload", "runAt"],
                },
              },
            },
          },
          responses: { "201": { description: "Scheduled" } },
        },
      },
      "/apps/{app}/schedules/{id}/cancel": {
        patch: {
          summary: "Cancel a pending schedule",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "200": { description: "Canceled" } },
        },
      },
      "/apps/{app}/schedules/{id}/run": {
        post: {
          summary: "Run a schedule immediately",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "200": { description: "Applied/failed counters" } },
        },
      },
      "/apps/{app}/errors": {
        get: {
          summary: "List telemetry errors",
          parameters: [
            appParam,
            { name: "q", in: "query", schema: { type: "string" } },
            { name: "level", in: "query", schema: { type: "string", enum: ["warn", "error", "fatal"] } },
            { name: "resolved", in: "query", schema: { type: "boolean" } },
            { name: "limit", in: "query", schema: { type: "integer", default: 50 } },
            { name: "offset", in: "query", schema: { type: "integer", default: 0 } },
          ],
          responses: { "200": { description: "Stats plus paginated errors" } },
        },
        delete: {
          summary: "Clear telemetry errors",
          description: "Requires the write scope.",
          parameters: [appParam],
          responses: { "204": { description: "Cleared" } },
        },
      },
      "/apps/{app}/errors/{id}": {
        patch: {
          summary: "Mark an error resolved or open",
          description: "Requires the write scope.",
          parameters: [appParam, idParam],
          responses: { "200": { description: "Updated" } },
        },
      },
      "/apps/{app}/shield": {
        get: {
          summary: "Read the Shield policy and recent sessions",
          parameters: [appParam],
          responses: { "200": { description: "Policy, HAL policy and sessions" } },
        },
      },
      "/apps/{app}/shield/config": {
        put: {
          summary: "Update the Shield policy",
          description: "Requires the write scope. Changes apply to the next handshake; no APK update is needed.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ShieldConfig" },
              },
            },
          },
          responses: { "200": { description: "Updated policy" } },
        },
      },
      "/apps/{app}/shield/session": {
        post: {
          summary: "Create an ephemeral Shield session",
          description:
            "Binds a signed session to a hashed HWID, rotates the key epoch and evaluates integrity signals. Returns a token; no prior session is required.",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["hwid"],
                  properties: {
                    hwid: { type: "string" },
                    member: { type: "string", nullable: true },
                    appVersion: { type: "string" },
                    deviceModel: { type: "string" },
                    signals: { type: "object", additionalProperties: true },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Session created", content: { "application/json": { schema: { $ref: "#/components/schemas/ShieldSession" } } } },
            "403": { description: "Integrity blocked or HWID banned" },
          },
        },
      },
      "/apps/{app}/shield/challenge": {
        post: {
          summary: "Issue a single-use integrity challenge",
          parameters: [appParam, sessionHeader],
          responses: { "200": { description: "Nonce, context, TTL and HMAC algorithm" } },
        },
      },
      "/apps/{app}/shield/challenge/verify": {
        post: {
          summary: "Verify an integrity challenge",
          description:
            "Proof is HMAC-SHA256(sessionKey, context), base64url. Failures increment the session counter and can block it.",
          parameters: [appParam, sessionHeader],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["challengeId", "proof"],
                  properties: {
                    challengeId: { type: "string" },
                    proof: { type: "string" },
                    hwid: { type: "string" },
                    signals: { type: "object", additionalProperties: true },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Verified" }, "403": { description: "Invalid proof or blocked" } },
        },
      },
      "/apps/{app}/shield/keepalive": {
        post: {
          summary: "Renew the Shield session",
          parameters: [appParam, sessionHeader],
          responses: { "200": { description: "New token and expiry" } },
        },
      },
      "/apps/{app}/trust/anchor": {
        post: {
          summary: "Register a device-bound trust anchor",
          description:
            "Registers an EC P-256 public key from Android Keystore and binds it to the APK certificate and a pseudonymous HWID hash. The private key never leaves the device. After `/trust/anchor/attest`, the server binds an immutable hardware fingerprint derived from the attested key, device hash, package/certificate, boot state and verified-boot key.",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["packageName", "apkCertSha256", "publicKey", "hwid"],
                  properties: {
                    packageName: { type: "string" },
                    apkCertSha256: { type: "string" },
                    publicKey: { type: "string", description: "SPKI DER in base64 or base64url" },
                    hwid: { type: "string" },
                    securityLevel: { type: "string", enum: ["strongbox", "tee", "software", "unknown"] },
                    appVersion: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Anchor registered" },
            "200": { description: "Existing anchor refreshed" },
            "403": { description: "Certificate mismatch or anchor revoked" },
          },
        },
      },
      "/apps/{app}/trust/challenge": {
        post: {
          summary: "Issue a single-use ECDSA trust challenge",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["anchorId", "hwid"],
                  properties: {
                    anchorId: { type: "string" },
                    hwid: { type: "string" },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Challenge context, nonce and TTL" } },
        },
      },
      "/apps/{app}/trust/lease": {
        post: {
          summary: "Verify the anchor signature and issue a short-lived lease",
          description:
            "The client signs the challenge context with its Keystore key. The server verifies the ECDSA signature, package pin and version policy, then returns a signed Ed25519 lease.",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["anchorId", "challengeId", "signature", "hwid", "packageName", "apkCertSha256", "version"],
                  properties: {
                    anchorId: { type: "string" },
                    challengeId: { type: "string" },
                    signature: { type: "string" },
                    hwid: { type: "string" },
                    packageName: { type: "string" },
                    apkCertSha256: { type: "string" },
                    version: { type: "string" },
                    versionCode: { type: "integer" },
                    ttlSec: { type: "integer" },
                  },
                },
              },
            },
          },
          responses: {
            "201": { description: "Lease issued" },
            "403": { description: "Signature invalid, clone or trust denied" },
            "409": { description: "Challenge replayed" },
            "410": { description: "Challenge expired" },
          },
        },
      },
      "/apps/{app}/trust/status": {
        get: {
          summary: "Read anchor and lease status",
          description:
            "Returns the anchor's immutable hardware fingerprint once it has been attested, plus the short display form and binding timestamp.",
          security: [],
          parameters: [
            appParam,
            {
              name: "anchorId",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            {
              name: "leaseId",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
          ],
          responses: { "200": { description: "Anchor and lease status" } },
        },
      },
      "/apps/{app}/shield/verify-asset": {
        post: {
          summary: "Server-side asset integrity verification",
          description:
            "Compares sha256/size/version with the stored asset and optionally executes a VM program. Returns a short-lived grant bound to session, subject, asset and hash.",
          parameters: [appParam, sessionHeader],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["assetKey"],
                  properties: {
                    assetKey: { type: "string" },
                    sha256: { type: "string" },
                    size: { type: "integer" },
                    version: { type: "integer" },
                    programKey: { type: "string" },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "valid, reasons, canonical asset and optional grant" } },
        },
      },
      "/apps/{app}/shield/verify-state": {
        post: {
          summary: "Server-side aggregate state validation",
          description:
            "Accepts one canonical state hash (and optionally component hashes). When challenges are enabled, proof is HMAC-SHA256(sessionKey, context + '|state|' + stateHash), base64url.",
          parameters: [appParam, sessionHeader],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["stateHash"],
                  properties: {
                    stateHash: { type: "string" },
                    components: {
                      type: "array",
                      maxItems: 128,
                      items: {
                        type: "object",
                        required: ["key", "sha256"],
                        properties: {
                          key: { type: "string" },
                          sha256: { type: "string" },
                          version: { type: "integer", minimum: 0 },
                        },
                      },
                    },
                    challengeId: { type: "string" },
                    proof: { type: "string" },
                    hwid: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "valid, expectedStateHash, mismatches and server checks" },
            "403": { description: "Challenge required or invalid" },
          },
        },
      },
      "/apps/{app}/shield/behavior": {
        post: {
          summary: "Submit a behavior sample",
          parameters: [appParam, sessionHeader],
          responses: { "200": { description: "Aggregated smoothing/polling profile" } },
        },
      },
      "/apps/{app}/shield/behavior/profile": {
        get: {
          summary: "Read the behavior profile for the current subject",
          parameters: [appParam, sessionHeader],
          responses: { "200": { description: "Smoothing, polling and confidence" } },
        },
      },
      "/apps/{app}/shield/jobs": {
        post: {
          summary: "Queue a decoupled asset_verify or vm job",
          parameters: [appParam, sessionHeader],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["type", "payload"],
                  properties: {
                    type: { type: "string", enum: ["asset_verify", "vm"] },
                    payload: { type: "object", additionalProperties: true },
                  },
                },
              },
            },
          },
          responses: { "202": { description: "Job queued" } },
        },
      },
      "/apps/{app}/shield/jobs/{jobId}": {
        get: {
          summary: "Poll a decoupled job",
          parameters: [appParam, sessionHeader, { name: "jobId", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "Job status and result" }, "404": { description: "Not found for this subject" } },
        },
      },
      "/apps/{app}/vm/{key}/execute": {
        post: {
          summary: "Execute a server-side bytecode program",
          description:
            "The interpreter never returns bytecode. Requires a recent challenge and vmEnabled. Input is limited to 64 KB and execution to bounded steps.",
          parameters: [appParam, sessionHeader, { name: "key", in: "path", required: true, schema: { type: "string" } }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { type: "object", properties: { input: {} } },
              },
            },
          },
          responses: { "200": { description: "Program result, digest and step count" } },
        },
      },
      "/apps/{app}/hotfix": {
        get: {
          summary: "Download the newest compatible hotfix bundle",
          description:
            "Selects a published bundle by platform, channel and app version range, optionally runs a server-side CyberPlague VM program, and returns a fresh NXHOT1 envelope. Requires a read API key, a Shield session, or public read when Shield is disabled. Supports ETag/304.",
          parameters: [
            appParam,
            {
              name: "platform",
              in: "query",
              required: false,
              schema: { type: "string", default: "android" },
            },
            {
              name: "channel",
              in: "query",
              required: false,
              schema: { type: "string", default: "stable" },
            },
            {
              name: "appVersion",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Used for min/max compatibility and bundle selection.",
            },
            {
              name: "bundleId",
              in: "query",
              required: false,
              schema: { type: "integer" },
              description: "Pin a specific published bundle.",
            },
            {
              name: "hwid",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Required when authenticating with a Shield session.",
            },
            { ...sessionHeader, required: false },
          ],
          responses: {
            "200": {
              description: "NXHOT1 envelope and bundle metadata",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/HotfixResponse" },
                },
              },
            },
            "304": { description: "Bundle unchanged for this ETag" },
            "404": { description: "No compatible published bundle" },
          },
        },
      },
      "/apps/{app}/engine-hooks": {
        get: {
          summary: "Resolve a signed engine-hook dispatch map",
          description:
            "Selects a published bundle by device tier and app version, filters values through the engine-hook allowlist, and returns a fresh NXHOT1 envelope. Hooks name implementations already registered by the app's engine; the API never sends code, addresses or offsets. Supports ETag/304.",
          parameters: [
            appParam,
            {
              name: "platform",
              in: "query",
              required: false,
              schema: { type: "string", default: "android" },
            },
            {
              name: "appVersion",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            {
              name: "ramMb",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1 },
              description: "Device RAM used to detect low, mid or high tier.",
            },
            {
              name: "tier",
              in: "query",
              required: false,
              schema: { type: "string", enum: ["low", "mid", "high"] },
              description: "Explicit tier override.",
            },
            {
              name: "channel",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Optional channel override; falls back to the tier channel.",
            },
            {
              name: "hwid",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            { ...sessionHeader, required: false },
          ],
          responses: {
            "200": {
              description: "NXHOT1 envelope, engine tier and filtered hook map",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/EngineHooksResponse" },
                },
              },
            },
            "304": { description: "Engine hook bundle unchanged for this ETag" },
            "404": { description: "No published bundle contains registered engine hooks" },
          },
        },
      },
      "/apps/{app}/hotfix/ack": {
        post: {
          summary: "Acknowledge a hotfix application",
          description:
            "Records applied, failed or rejected. Requires a write API key or a Shield session. The raw HWID is never stored; only its SHA-256 and an opaque subject.",
          parameters: [appParam, { ...sessionHeader, required: false }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["bundleId", "status"],
                  properties: {
                    bundleId: { type: "integer" },
                    status: { type: "string", enum: ["applied", "failed", "rejected"] },
                    error: { type: "string", maxLength: 240 },
                    latencyMs: { type: "integer", minimum: 0, maximum: 600000 },
                    platform: { type: "string" },
                    appVersion: { type: "string" },
                    hwid: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "202": { description: "Event recorded" },
            "404": { description: "Bundle not found for this app" },
          },
        },
      },
      "/apps/{app}/identity": {
        get: {
          summary: "Signed dynamic identity",
          description:
            "Returns the live branding payload signed with Ed25519. The app pins the public key and verifies the canonical payload before applying text, splash art or support links. Supports ETag/304.",
          security: [],
          parameters: [appParam],
          responses: {
            "200": {
              description: "Signed identity payload",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Identity" },
                },
              },
            },
            "304": { description: "Identity unchanged" },
          },
        },
      },
      "/apps/{app}/identity/key": {
        get: {
          summary: "Ed25519 public identity key",
          description:
            "SPKI DER public key in base64 plus keyId. Pin it in the app; rotate only with a build that trusts the new key.",
          security: [],
          parameters: [appParam],
          responses: {
            "200": {
              description: "Public key metadata",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      algorithm: { type: "string", const: "Ed25519" },
                      keyId: { type: "string" },
                      format: { type: "string", const: "spki-der-base64" },
                      publicKey: { type: "string" },
                    },
                  },
                },
              },
            },
          },
        },
      },
      "/apps/{app}/update": {
        get: {
          summary: "Update splash state",
          description:
            "Compares the installed version with the published version and returns the update splash contract. Force update marks the update as required.",
          security: [],
          parameters: [
            appParam,
            {
              name: "version",
              in: "query",
              required: false,
              schema: { type: "string" },
              description: "Installed app version. The alias appVersion is also accepted.",
            },
          ],
          responses: {
            "200": {
              description: "Update availability, copy, splash image and direct link",
              content: {
                "application/json": {
                  schema: {
                    allOf: [
                      { $ref: "#/components/schemas/UpdateState" },
                      {
                        type: "object",
                        properties: {
                          app: {
                            type: "object",
                            properties: { slug: { type: "string" }, name: { type: "string" } },
                          },
                          etag: { type: "string" },
                        },
                      },
                    ],
                  },
                },
              },
            },
            "304": { description: "Update state unchanged" },
          },
        },
      },
      "/apps/{app}/version-policy": {
        get: {
          summary: "Version kill-switch policy",
          description:
            "Returns the signed policy for an exact build, platform and channel. A blocked policy tells the SDK to stop the engine and render the mandatory maintenance splash.",
          security: [],
          parameters: [
            appParam,
            {
              name: "version",
              in: "query",
              required: true,
              schema: { type: "string" },
              description: "Exact build identifier. appVersion and build are accepted aliases.",
            },
            {
              name: "platform",
              in: "query",
              required: false,
              schema: { type: "string", default: "android" },
            },
            {
              name: "channel",
              in: "query",
              required: false,
              schema: { type: "string", default: "stable" },
            },
          ],
          responses: {
            "200": {
              description: "Policy plus Ed25519 signature",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      app: {
                        type: "object",
                        properties: { slug: { type: "string" }, name: { type: "string" } },
                      },
                      policy: {
                        type: "object",
                        properties: {
                          blocked: { type: "boolean" },
                          status: { type: "string", enum: ["allowed", "obsolete", "blocked"] },
                          version: { type: "string" },
                          platform: { type: "string" },
                          channel: { type: "string" },
                          title: { type: "string" },
                          message: { type: "string" },
                          buttonLabel: { type: "string" },
                          updateUrl: { type: "string", nullable: true },
                          splashImageUrl: { type: "string", nullable: true },
                          blockEngine: { type: "boolean" },
                          reason: { type: "string", nullable: true },
                          checkedAt: { type: "string", format: "date-time" },
                        },
                      },
                      signature: { type: "object" },
                    },
                  },
                },
              },
            },
          },
        },
      },
      "/apps/{app}/licenses/activate": {
        post: {
          summary: "Activate a license on a device",
          description:
            "Validates the key, enforces the device limit and stores only an HMAC of the HWID. The key can be sent in the x-cyber-plague-license header or in the JSON body.",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["hwid"],
                  properties: {
                    key: { type: "string" },
                    hwid: { type: "string" },
                    deviceLabel: { type: "string" },
                    model: { type: "string" },
                    manufacturer: { type: "string" },
                    osVersion: { type: "string" },
                    appVersion: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Activated license and device state" },
            "403": { description: "Invalid, blocked, expired or device-limit reached" },
          },
        },
      },
      "/apps/{app}/licenses/validate": {
        post: {
          summary: "Validate a license without activating",
          description: "Returns valid=true or a reason such as invalid_license, license_expired or device_blocked.",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["hwid"],
                  properties: { key: { type: "string" }, hwid: { type: "string" } },
                },
              },
            },
          },
          responses: { "200": { description: "Validation result" } },
        },
      },
      "/apps/{app}/licenses/deactivate": {
        post: {
          summary: "Release a device from a license",
          description: "Deletes the device binding so the slot can be used on another device.",
          security: [],
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["hwid"],
                  properties: { key: { type: "string" }, hwid: { type: "string" } },
                },
              },
            },
          },
          responses: { "200": { description: "Device released" }, "404": { description: "License not found" } },
        },
      },
      "/apps/{app}/runtime-map": {
        get: {
          summary: "Resolve the symbolic layout of the app's own runtime",
          description:
            "Returns field names, types, ranges and offsets relative to the app's ParameterStore buffer. This is not a third-party memory map and contains no absolute virtual addresses.",
          parameters: [
            appParam,
            {
              name: "key",
              in: "query",
              required: true,
              schema: { type: "string" },
            },
            {
              name: "platform",
              in: "query",
              required: false,
              schema: { type: "string", default: "android" },
            },
            {
              name: "appVersion",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            {
              name: "hwid",
              in: "query",
              required: false,
              schema: { type: "string" },
            },
            { ...sessionHeader, required: false },
          ],
          responses: {
            "200": {
              description: "Runtime layout",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      map: { $ref: "#/components/schemas/RuntimeMap" },
                      sha256: { type: "string" },
                      etag: { type: "string" },
                    },
                  },
                },
              },
            },
            "304": { description: "Layout unchanged" },
            "404": { description: "No active map for this key/version" },
          },
        },
      },
      "/apps/{app}/protection": {
        get: {
          summary: "Read the final anti-tampering policy",
          description:
            "Returns the opt-in self-destruct policy, expected binary/signature hashes, memory-only asset limits and endpoint discovery settings.",
          parameters: [appParam],
          responses: {
            "200": { description: "Protection policy and public signing key metadata" },
            "401": { description: "Read API key required" },
          },
        },
        patch: {
          summary: "Update the final anti-tampering policy",
          description:
            "Destructive cleanup is opt-in and defaults to quarantine. Purge is a separate explicit mode and only executes with a valid Ed25519 command bound to the app and device.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    selfDestructEnabled: { type: "boolean" },
                    selfDestructMode: { type: "string", enum: ["quarantine", "purge"] },
                    selfDestructOnLicense: { type: "boolean" },
                    selfDestructGraceSec: { type: "integer", minimum: 30, maximum: 86400 },
                    expectedBinarySha256: { type: "string", nullable: true },
                    expectedSignatureSha256: { type: "string", nullable: true },
                    memoryOnlyAssets: { type: "boolean" },
                    memoryOnlyMaxBytes: { type: "integer", minimum: 1048576, maximum: 536870912 },
                    endpointDiscovery: { type: "boolean" },
                    endpointTtlSec: { type: "integer", minimum: 30, maximum: 3600 },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Updated policy" },
            "400": { description: "Invalid policy value" },
            "401": { description: "Write API key required" },
          },
        },
      },
      "/apps/{app}/protection/endpoint-key": {
        get: {
          summary: "Fetch the endpoint manifest verification key",
          description:
            "Returns the Ed25519 public key and key id. Pin this public key in the app build; the endpoint is public and contains no secret.",
          parameters: [appParam],
          responses: {
            "200": { description: "Ed25519 public key metadata" },
            "404": { description: "Endpoint discovery is disabled" },
          },
        },
      },
      "/apps/{app}/protection/endpoint-manifest": {
        get: {
          summary: "Fetch a signed endpoint manifest",
          description:
            "Returns a base64url payload and Ed25519 signature. The app verifies the exact payload bytes before applying apiBase or mirrors. The manifest also carries memory-only and self-destruct policy hints. Public-read apps may fetch it without a key for bootstrap; private apps require a read key or runtime session.",
          parameters: [appParam, { ...sessionHeader, required: false }],
          responses: {
            "200": { description: "Signed envelope: payload, signature, keyId" },
            "401": {
              description:
                "Read API key or runtime session required for a private app",
            },
            "503": {
              description:
                "Signing key is not configured, or production has no trusted PUBLIC_BASE_URL/workspace apiBaseUrl",
            },
          },
        },
      },
      "/apps/{app}/protection/attest": {
        post: {
          summary: "Attest binary integrity and receive a protection decision",
          description:
            "The app sends only hashes and identity metadata. The server compares them with the configured baseline and may return a signed quarantine/purge command. Missing hashes never trigger destructive cleanup without an explicit baseline.",
          parameters: [appParam, { ...sessionHeader, required: false }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["hwid"],
                  properties: {
                    hwid: { type: "string" },
                    binarySha256: { type: "string" },
                    signatureSha256: { type: "string" },
                    appVersion: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Attestation accepted; action none or lock" },
            "403": {
              description:
                "Attestation rejected. The body contains reasons and an optional signed cleanup command.",
            },
            "401": { description: "Write API key or runtime session required" },
          },
        },
      },
      "/apps/{app}/patches": {
        get: {
          summary: "List declarative compatibility patches",
          description:
            "Admin view. Patches are versioned, allowlisted operations; they never contain native code or memory addresses.",
          parameters: [appParam],
          responses: {
            "200": {
              description: "Patches for the app",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      patches: {
                        type: "array",
                        items: { $ref: "#/components/schemas/ContractPatch" },
                      },
                    },
                  },
                },
              },
            },
            "401": { description: "Read API key required" },
          },
        },
        post: {
          summary: "Create a compatibility patch",
          description:
            "The server validates every operation against the allowlist, computes SHA-256 and stores the patch. Publish it to make it eligible for delivery.",
          parameters: [appParam],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["name", "operations"],
                  properties: {
                    name: { type: "string", maxLength: 80 },
                    version: { type: "integer", minimum: 1, default: 1 },
                    sourceContract: { type: "integer", minimum: 1, default: 1 },
                    targetContract: { type: "integer", minimum: 1, default: 3 },
                    platform: { type: "string", default: "any" },
                    channel: { type: "string", default: "stable" },
                    minAppVersion: { type: "string", nullable: true },
                    maxAppVersion: { type: "string", nullable: true },
                    priority: { type: "integer", default: 0 },
                    status: {
                      type: "string",
                      enum: ["draft", "published", "archived"],
                      default: "draft",
                    },
                    operations: {
                      type: "array",
                      minItems: 1,
                      maxItems: 64,
                      items: { $ref: "#/components/schemas/ContractPatchOperation" },
                    },
                    notes: { type: "string", nullable: true },
                  },
                },
              },
            },
          },
          responses: {
            "201": {
              description: "Created patch",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ContractPatch" },
                },
              },
            },
            "400": { description: "Invalid operation, version range or duplicate name/version" },
            "401": { description: "Write API key required" },
          },
        },
      },
      "/apps/{app}/patches/{id}": {
        patch: {
          summary: "Update or publish a compatibility patch",
          parameters: [
            appParam,
            { name: "id", in: "path", required: true, schema: { type: "integer" } },
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    name: { type: "string" },
                    version: { type: "integer" },
                    sourceContract: { type: "integer" },
                    targetContract: { type: "integer" },
                    platform: { type: "string" },
                    channel: { type: "string" },
                    minAppVersion: { type: "string", nullable: true },
                    maxAppVersion: { type: "string", nullable: true },
                    priority: { type: "integer" },
                    status: { type: "string", enum: ["draft", "published", "archived"] },
                    operations: {
                      type: "array",
                      minItems: 1,
                      maxItems: 64,
                      items: { $ref: "#/components/schemas/ContractPatchOperation" },
                    },
                    notes: { type: "string", nullable: true },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Updated patch" },
            "400": { description: "Invalid patch" },
            "404": { description: "Patch not found" },
          },
        },
        delete: {
          summary: "Delete a compatibility patch",
          parameters: [
            appParam,
            { name: "id", in: "path", required: true, schema: { type: "integer" } },
          ],
          responses: {
            "204": { description: "Deleted" },
            "404": { description: "Patch not found" },
          },
        },
      },
      "/apps/{app}/compatibility": {
        get: {
          summary: "Resolve and deliver a signed compatibility patch",
          description:
            "Matches the app version, current contract, platform and channel. The response carries an Ed25519-signed envelope whose operations are declarative and allowlisted. The SDK verifies the exact payload bytes before applying anything; no APK or native code is delivered.",
          parameters: [
            appParam,
            { name: "appVersion", in: "query", required: false, schema: { type: "string" } },
            {
              name: "contractVersion",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 100 },
            },
            { name: "platform", in: "query", required: false, schema: { type: "string" } },
            { name: "channel", in: "query", required: false, schema: { type: "string" } },
            { ...sessionHeader, required: false },
          ],
          responses: {
            "200": {
              description: "Patch delivery or an up-to-date/no-patch result",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ContractPatchDelivery" },
                },
              },
            },
            "401": { description: "Read API key or runtime session required for a private app" },
            "503": { description: "Signing key is not configured" },
          },
        },
      },
      "/apps/{app}/compatibility/ack": {
        post: {
          summary: "Acknowledge a compatibility patch",
          description:
            "Records applied, failed or rejected. The subject is an opaque hash of the session/HWID; the raw HWID is never returned.",
          parameters: [appParam, { ...sessionHeader, required: false }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["patchId", "status"],
                  properties: {
                    patchId: { type: "integer" },
                    status: { type: "string", enum: ["applied", "failed", "rejected"] },
                    hwid: { type: "string" },
                    appVersion: { type: "string" },
                    sourceContract: { type: "integer" },
                    targetContract: { type: "integer" },
                    platform: { type: "string" },
                    latencyMs: { type: "integer", minimum: 0 },
                    error: { type: "string", maxLength: 255 },
                  },
                },
              },
            },
          },
          responses: {
            "202": { description: "Acknowledgement recorded" },
            "400": { description: "Invalid status or patch id" },
            "401": { description: "Write API key or runtime session required" },
            "404": { description: "Patch not found for this app" },
          },
        },
      },
    },
  };
}
