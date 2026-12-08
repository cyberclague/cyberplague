CREATE TABLE `trustAnchors` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`anchorId` varchar(64) NOT NULL,
	`packageName` varchar(255) NOT NULL,
	`apkCertSha256` varchar(64) NOT NULL,
	`publicKey` varchar(1024) NOT NULL,
	`publicKeySha256` varchar(64) NOT NULL,
	`securityLevel` enum('strongbox','tee','software','unknown') NOT NULL DEFAULT 'unknown',
	`deviceHash` varchar(64) NOT NULL,
	`status` enum('active','revoked','expired') NOT NULL DEFAULT 'active',
	`trustLevel` enum('basic','attested','strongbox','untrusted') NOT NULL DEFAULT 'basic',
	`lastSeenAt` timestamp NOT NULL DEFAULT (now()),
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`revokedAt` timestamp,
	`revokedReason` varchar(255),
	CONSTRAINT `trustAnchors_id` PRIMARY KEY(`id`),
	CONSTRAINT `trust_anchors_anchor_unique` UNIQUE(`anchorId`),
	CONSTRAINT `trust_anchors_app_key_unique` UNIQUE(`appId`,`publicKeySha256`)
);
--> statement-breakpoint
CREATE TABLE `trustChallenges` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`anchorId` varchar(64) NOT NULL,
	`challengeId` varchar(64) NOT NULL,
	`context` varchar(512) NOT NULL,
	`status` enum('pending','passed','failed','expired') NOT NULL DEFAULT 'pending',
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	`expiresAt` timestamp NOT NULL,
	`verifiedAt` timestamp,
	CONSTRAINT `trustChallenges_id` PRIMARY KEY(`id`),
	CONSTRAINT `trust_challenges_challenge_unique` UNIQUE(`challengeId`)
);
--> statement-breakpoint
CREATE TABLE `trustLeases` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`leaseId` varchar(64) NOT NULL,
	`anchorId` varchar(64) NOT NULL,
	`packageName` varchar(255) NOT NULL,
	`apkCertSha256` varchar(64) NOT NULL,
	`deviceHash` varchar(64) NOT NULL,
	`version` varchar(64),
	`versionCode` int,
	`trustLevel` enum('basic','attested','strongbox','untrusted') NOT NULL DEFAULT 'basic',
	`capabilitiesJson` json,
	`status` enum('active','revoked','expired','rotated') NOT NULL DEFAULT 'active',
	`envelopeJson` json,
	`issuedAt` timestamp NOT NULL DEFAULT (now()),
	`expiresAt` timestamp NOT NULL,
	`revokedAt` timestamp,
	`revokedReason` varchar(255),
	CONSTRAINT `trustLeases_id` PRIMARY KEY(`id`),
	CONSTRAINT `trust_leases_lease_unique` UNIQUE(`leaseId`)
);
--> statement-breakpoint
CREATE INDEX `trust_anchors_app_status_idx` ON `trustAnchors` (`appId`,`status`);--> statement-breakpoint
CREATE INDEX `trust_anchors_app_device_idx` ON `trustAnchors` (`appId`,`deviceHash`);--> statement-breakpoint
CREATE INDEX `trust_challenges_app_anchor_idx` ON `trustChallenges` (`appId`,`anchorId`);--> statement-breakpoint
CREATE INDEX `trust_leases_app_status_idx` ON `trustLeases` (`appId`,`status`);--> statement-breakpoint
CREATE INDEX `trust_leases_anchor_status_idx` ON `trustLeases` (`anchorId`,`status`);--> statement-breakpoint
CREATE INDEX `trust_leases_app_expires_idx` ON `trustLeases` (`appId`,`expiresAt`);