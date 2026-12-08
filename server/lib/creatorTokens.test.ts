import { generateKeyPair, exportPKCS8 } from "jose";
import { afterEach, describe, expect, it } from "vitest";
import {
  issueCapabilityToken,
  isCreatorControlEnabled,
  isCreatorInstanceActive,
  isCreatorSessionUsable,
  isCreatorTokenRecordUsable,
  verifyCapabilityToken,
} from "./creatorTokens";

const originalKey = process.env.CYBER_PLAGUE_CREATOR_PRIVATE_KEY;

afterEach(() => {
  if (originalKey === undefined)
    delete process.env.CYBER_PLAGUE_CREATOR_PRIVATE_KEY;
  else process.env.CYBER_PLAGUE_CREATOR_PRIVATE_KEY = originalKey;
});

async function configureKey() {
  const { privateKey } = await generateKeyPair("RS256", { extractable: true });
  process.env.CYBER_PLAGUE_CREATOR_PRIVATE_KEY = await exportPKCS8(privateKey);
}

describe("creator capability tokens", () => {
  it("emits and verifies short-lived claims with issuer/audience", async () => {
    await configureKey();
    const issued = await issueCapabilityToken({
      instanceId: "instance-1",
      accountId: "42",
      realm: "local",
      capabilities: ["creator.read"],
      ttlSec: 60,
    });
    const verified = await verifyCapabilityToken(issued.token, {
      instanceId: "instance-1",
      realm: "local",
    });
    expect(verified.iss).toBe("cyberplague.creator");
    expect(verified.aud).toBe("cyberplague-creator");
    expect(verified.jti).toBe(issued.claims.jti);
    expect(verified.capabilities).toEqual(["creator.read"]);
  });

  it("fails closed when signing key is absent", async () => {
    delete process.env.CYBER_PLAGUE_CREATOR_PRIVATE_KEY;
    await expect(
      issueCapabilityToken({
        instanceId: "i",
        accountId: "a",
        realm: "r",
        capabilities: ["read"],
      }),
    ).rejects.toThrow("not configured");
  });
});

describe("creator kill switches", () => {
  it("defaults missing controls to disabled and honors each switch", () => {
    expect(isCreatorControlEnabled(undefined, "registration")).toBe(false);
    expect(
      isCreatorControlEnabled({ registrationEnabled: true }, "registration"),
    ).toBe(true);
    expect(
      isCreatorControlEnabled({ registrationEnabled: true }, "heartbeat"),
    ).toBe(false);
    expect(isCreatorControlEnabled({ issuanceEnabled: true }, "issuance")).toBe(
      true,
    );
  });

  it("fails closed for revoked or inactive records", () => {
    const now = new Date("2026-01-01T00:00:00.000Z");
    expect(isCreatorInstanceActive("suspended")).toBe(false);
    expect(isCreatorInstanceActive("revoked")).toBe(false);
    expect(
      isCreatorSessionUsable(
        { status: "revoked", expiresAt: "2026-01-01T01:00:00Z" },
        now,
      ),
    ).toBe(false);
    expect(
      isCreatorSessionUsable(
        { status: "active", expiresAt: "2025-12-31T23:59:59Z" },
        now,
      ),
    ).toBe(false);
    expect(
      isCreatorTokenRecordUsable(
        { revokedAt: new Date(), expiresAt: "2026-01-01T01:00:00Z" },
        now,
      ),
    ).toBe(false);
    expect(
      isCreatorTokenRecordUsable({ expiresAt: "2025-12-31T23:59:59Z" }, now),
    ).toBe(false);
  });
});
