CREATE TABLE `hardwareAttestations` (
	`id` int AUTO_INCREMENT NOT NULL,
	`appId` int NOT NULL,
	`subject` varchar(120) NOT NULL,
	`nonce` varchar(64) NOT NULL,
	`status` enum('pending','passed','failed','expired') NOT NULL DEFAULT 'pending',
	`trustLevel` enum('strongbox','tee','software','none') NOT NULL DEFAULT 'none',
	`verdict` enum('trusted','degraded','untrusted','unknown') NOT NULL DEFAULT 'unknown',
	`deviceHash` varchar(64),
	`packageName` varchar(255),
	`appVersion` varchar(64),
	`apkCertSha256` varchar(64),
	`keyFingerprint` varchar(64),
	`securityLevel` int,
	`deviceLocked` boolean,
	`verifiedBootState` int,
	`reasonsJson` json,
	`reportJson` json,
	`expiresAt` timestamp NOT NULL,
	`verifiedAt` timestamp,
	`createdAt` timestamp NOT NULL DEFAULT (now()),
	CONSTRAINT `hardwareAttestations_id` PRIMARY KEY(`id`),
	CONSTRAINT `hardware_attestations_nonce_unique` UNIQUE(`nonce`)
);
--> statement-breakpoint
CREATE INDEX `hardware_attestations_app_created_idx` ON `hardwareAttestations` (`appId`,`createdAt`);--> statement-breakpoint
CREATE INDEX `hardware_attestations_app_subject_idx` ON `hardwareAttestations` (`appId`,`subject`);